// 全局状态与核心业务编排：身份生命周期、联系人、群组、加密发送、粘贴/网络接收
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { inTauri, isDemoMode, tauri } from "./db";
import { useUpdater } from "./useUpdater";
import { beginActiveWriteSession, endActiveWriteSession } from "./sessionFence";
import { onWebDbVersionChange } from "./webDb";
import {
  DEFAULT_SETTINGS,
  normalizeUpdateDownloadMode,
  type AppSettings,
  type Contact,
  type FileTransferState,
  type Group,
  type Identity,
  type IdentityGateStatus,
  type Message,
  type MessageChannel,
  type PartialMessage,
  type PersistedFileTransfer,
  type ProfileSummary,
  type ReplacementContactInput,
  type ReplacementMessageInput,
  type PendingJoinSummary,
  type PushWebhookKind,
  type RelayBlobBypassInfo,
  type RelayDeviceInfo,
  type RelayQueueStats,
  type RoomEndpoint,
  type RoomEndpointRuntime,
  type RoomHealthInfo,
  type SecurityPosture,
  type WipeProtectionStatus,
} from "./types";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import * as pgp from "./pgp";
import {
  isValidConvKey,
  maxWatermark,
  mergeBackfilledUnreadWatermark,
  normalizeBackfilledUnreadIds,
  normalizeServerTimestampMs,
  parseReadWatermarks,
  resolveInboundMessageTimestamp,
  serializeReadWatermarks,
  sortMessagesChronologically,
  upsertSortedMessage,
  watermarkForMessages,
  watermarksEqual,
  type ReadWatermark,
  type ReadWatermarkMap,
} from "./messageOrdering";

/** 专用于标识解锁/工作区准备阶段因会话被锁定而中止，严禁被普通迁移 catch 吞掉（R3-P2-01） */
class UnlockCancelledError extends Error {
  constructor(message = "解锁过程中会话已被锁定，操作已中止") {
    super(message);
    this.name = "UnlockCancelledError";
  }
}

/** 标识单次网络分片发送被服务端拒绝或流控失败的带码错误，供 sendFile 识别可重试背压（queue_full / rate_limited） */
export class PacketSendError extends Error {
  readonly code?: string;
  readonly serverMessage?: string;
  readonly retryable: boolean;

  constructor(message: string, opts?: { code?: string; serverMessage?: string }) {
    super(message);
    this.name = "PacketSendError";
    this.code = opts?.code;
    this.serverMessage = opts?.serverMessage;
    this.retryable = opts?.code === "queue_full" || opts?.code === "rate_limited";
  }
}

/** 专用于标识自动导入路径因联系人存在本地删除墓碑而跳过，严禁复活联系人或清除墓碑（R7-P1-01） */
class ContactTombstonedSkipError extends Error {
  constructor(message = "联系人已被本地删除，已跳过自动导入") {
    super(message);
    this.name = "ContactTombstonedSkipError";
  }
}
import {
  FILE_CHUNK_SIZE,
  NET_FILE_BLOCK_SIZE,
  decryptFileChunk,
  decryptFileChunkRaw,
  deriveLocalStorageId,
  encodeAttachmentMessage,
  encryptFileChunk,
  encryptFileChunkRaw,
  formatOfflineStreamChunk,
  formatOfflineStreamHeader,
  generateFileId,
  generateFileKey,
  hashSourceStreaming,
  isImageMime,
  looksLikeFileControlPayload,
  parseAttachmentMessage,
  parseFileControlPayload,
  readSliceBytes,
  sanitizeFileName,
  sourceByteLength,
  streamParseOfflineCipherFile,
  totalChunksForSize,
  type AttachmentDescriptor,
  type FileChunkPayload,
  type FileManifestPayload,
} from "./fileTransfer";
import {
  LocalAttachmentIntegrityError,
  isLocalEncryptedString,
  streamDecryptLocalAttachment,
  zeroizeBytes,
} from "./localCrypto";
import {
  ARGON2ID_ALG,
  DEFAULT_ARGON2_M_KIB,
  DEFAULT_ARGON2_P,
  DEFAULT_ARGON2_T,
  FAILED_UNLOCK_COUNT_KEY,
  FAILED_WIPE_LIMIT_KEY,
  MAX_ARGON2_M_KIB,
  MAX_ARGON2_P,
  MAX_ARGON2_T,
  MIN_ARGON2_M_KIB,
  MIN_ARGON2_P,
  MIN_ARGON2_T,
  PRIMARY_PASSPHRASE_VERIFIER_KEY,
  WIPE_VERIFIER_KEY,
  createPrimaryPassphraseVerifier,
  createWipeVerifier,
  deriveArgon2idBytes,
  inspectWipeVerifier,
  parseFailedUnlockCount,
  parseFailedWipeLimit,
  parseWipeVerifier,
  verifyPrimaryPassphraseDetailed,
  verifyWipePassphrase,
  verifyWipePassphraseDetailed,
} from "./wipeProtection";
import { generateMundaneWorkspaceSeed } from "./decoyTemplates";
import {
  MAX_MEMORY_FALLBACK_EXPORT_BYTES,
  loadAttachmentBlobUrl,
  openStreamingExport,
  saveBinaryAttachment,
  type AttachmentVerifyExpectation,
} from "./platform";
import {
  DEFAULT_RELAY_BLOCK_LIMITS,
  assemble,
  base64ToBytes,
  bytesToBase64,
  parseBlocks,
  randomMsgId,
  splitMessage,
  splitMessageForNetwork,
  type ParsedBlock,
} from "./envelope";
import {
  KeyringPassphraseError,
  b64,
  bundlePgpBindingPayload,
  canonicalJson,
  findActiveRevocation,
  normalizeFpr,
  pqIdentityAnchor,
  toHex,
  unb64,
  verifyBundleIntegrity,
  verifyChain,
  type BundleV2,
  bundleInviteIdentityHash,
  inviteIdentityHashFromMeta,
  type Cert,
  type Revocation,
} from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";
import * as pqSession from "./pqSession";
import {
  extractPgpPublicKey,
  identityRevoked,
  inspectKeyMaterial,
  isSealV2,
  makeBundleLookup,
  parseContactBundle,
  parseSeal,
  sealToBytes,
  type BundleLookupEntry,
} from "./km";
import {
  RelayClient,
  normalizeRelayUrl,
  probeRelayEndpoint,
  validatePushWebhookUrlClient,
  type RelayDirectoryResult,
  type RelayHealthInfo,
  type RelayPushWebhookResult,
  type RelayStatus,
  type WebSocketLike,
} from "./relay";
import {
  BlobHttpError,
  MAX_BLOB_BYPASS_BYTES,
  constantTimeHexEqual,
  downloadEncryptedRelayBlob,
  packEncryptedBlobContainer,
  unpackEncryptedBlobContainer,
  uploadEncryptedRelayBlob,
  type BlobBypassPointer,
  type PackedBlobChunk,
} from "./blobBypass";
import { notifyNewEncryptedMessage } from "./notifications";
import {
  MAX_READ_RECEIPT_IDS,
  canAdvanceToRead,
  encodeReadReceiptPayload,
  looksLikeReadReceiptPayload,
  parseReadReceiptPayload,
} from "./readReceipts";
import {
  CONTACT_SYNC_CLOCK_SETTING,
  DEVICE_ID_SETTING,
  DEVICE_NAME_SETTING,
  MAX_INFLIGHT_SYNC_IMAGES,
  MAX_INLINE_SYNC_IMAGE_BYTES,
  MAX_SYNC_IMG_CHUNKS,
  ROOM_BOUND_DM_FPRS_SETTING,
  SYNC_SMALL_IMAGES_SETTING,
  defaultDeviceName,
  encodeSyncPayload,
  generateDeviceId,
  isValidDeviceId,
  nextMonotonicTimestamp,
  parseSyncPayload,
  sanitizeDeviceName,
  selfSyncRoomId,
  type ContactSyncClockEntry,
  type SyncImgChunkPayload,
  type SyncOutAttachmentPayload,
  type SyncOutMsgPayload,
  type SyncPayload,
} from "./deviceSync";
import {
  HISTORY_BATCH_ACK_TIMEOUT_MS,
  HISTORY_RECEIVE_IDLE_TIMEOUT_MS,
  HISTORY_SEND_PACING_MS,
  HISTORY_SESSION_TTL_MS,
  HISTORY_SYNC_ROOM_PREFIX,
  deriveHistoryPairCode,
  encodeHistorySyncPayload,
  generateHistorySessionId,
  historySyncRoomId,
  packHistoryBatches,
  parseHistorySyncPayload,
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
import { EndpointManager } from "./endpointManager";
import {
  approvePendingJoin,
  cancelRoomJoin,
  checkRoomJoinStatus,
  kickRoomMember,
  listPendingJoins,
  probeRoomEndpoint,
  rejectPendingJoin,
  setRoomMemberRole,
  submitSignedRoomJoin,
  type RoomPendingApprovalEvent,
  type RoomStateEvent,
} from "./roomClient";
import { normalizeRoomHttpUrl, stableGroupIdForRoomUrl } from "./roomInvite";

export interface Toast {
  id: number;
  text: string;
  kind: "info" | "success" | "error";
}

export interface ReceiveProgress {
  msgId: string;
  have: number;
  total: number;
  missing: number[];
  corrupt: number[];
}

export interface ReceiveReport {
  addedCount: number;
  duplicates: number;
  /** 已可靠处理并可 ACK 的端到端控制帧（如已读回执），不计入聊天消息新增数 */
  controlConsumed?: number;
  noBlocks: boolean;
  progress: ReceiveProgress[];
  errors: string[];
  /** 永久协议不兼容错误（如缺少旧版上下文），经典中继应隔离并确认避免队头阻塞（NEW-P1-02） */
  permanentReject?: boolean;
  /** 因本地尚无发送者公钥暂无法验签，可在同连接补拉公钥后自动重放 */
  missingSenderKey?: boolean;
  /** 因本地联系人仅有经典 PGP 公钥而消息为 SealV2，可在同连接补拉密钥束升级后自动重放 */
  missingSenderBundle?: boolean;
  /** 离线/网络清单在磁盘上已完整验证存在（区分已完成文件与一般重复消息，P1-08） */
  completedFile?: boolean;
  /** 离线导入精准匹配到的清单信息（不再按总片数猜测，P1-08） */
  manifestAdded?: { fileId: string; storageId: string; senderFpr: string; name: string; totalChunks: number };
  /** 离线重导命中已有消息时返回清单上下文，供导入器核对磁盘 verified 状态决定是否续导（P1-08） */
  duplicateManifest?: {
    fileId: string;
    storageId: string;
    senderFpr: string;
    manifest: FileManifestPayload;
    contactId: number | null;
    groupId: string | null;
  };
}

class MissingSenderKeyError extends Error {
  readonly kind: "key" | "bundle";
  constructor(kind: "key" | "bundle", message: string) {
    super(message);
    this.name = "MissingSenderKeyError";
    this.kind = kind;
  }
}

interface PendingRelayIncomingMessage {
  from: string;
  groupId: string | null;
  outerMsgId: string;
  blocks: string[];
  queueId?: number;
  queuedAt?: number;
  client: RelayClient;
  connGen: number;
  startEpoch: number;
  writeToken: number | null;
  needsBundle: boolean;
  attempts: number;
}

const MAX_PENDING_RELAY_MESSAGES = 64;
const MAX_PENDING_RELAY_REPLAY_ATTEMPTS = 3;

export type View =
  | { type: "chat"; contactId: number; endpointId?: string }
  | { type: "group"; groupId: string }
  | { type: "room"; endpointId: string }
  | { type: "unknown" }
  | { type: "settings" }
  | null;

const UNKNOWN_KEY = "unknown";
const PENDING_WIPE_RETRY_KEY = "pigeon_pending_wipe_retry";
const EMPTY_WORKSPACE_SHRED_EPOCH = "__EMPTY__";
const COMPLETED_CHUNK_KEYS_SETTING = "completed_chunk_keys_v1";
const READ_WATERMARKS_SETTING = "pigeon_read_watermarks_v1";
const MAX_COMPLETED_CHUNK_KEYS = 512;
const SYNC_IMG_TOMBSTONES_SETTING = "pigeon_sync_img_tombstones_v1";
const SYNC_IMG_TOMBSTONE_TTL_MS = 8 * 24 * 60 * 60 * 1000;
const MAX_SYNC_IMG_TOMBSTONES = 512;

function pruneSyncImgTombstoneMap(map: Map<string, number>, now = Date.now()): void {
  for (const [k, exp] of [...map.entries()]) {
    if (!k || typeof exp !== "number" || !Number.isFinite(exp) || exp <= now) {
      map.delete(k);
    }
  }
  if (map.size > MAX_SYNC_IMG_TOMBSTONES) {
    const entries = [...map.entries()].sort((a, b) => a[1] - b[1]);
    const excess = map.size - MAX_SYNC_IMG_TOMBSTONES;
    for (let i = 0; i < excess; i++) {
      map.delete(entries[i][0]);
    }
  }
}

interface PendingWipeRetryRecord {
  message: string;
  targetEpoch?: string;
  targetFingerprint?: string;
}

function parsePendingWipeRetry(raw: string): PendingWipeRetryRecord {
  try {
    const parsed = JSON.parse(raw) as Partial<PendingWipeRetryRecord>;
    if (parsed && typeof parsed === "object" && typeof parsed.message === "string") {
      return {
        message: parsed.message,
        targetEpoch: typeof parsed.targetEpoch === "string" && parsed.targetEpoch ? parsed.targetEpoch : undefined,
        targetFingerprint:
          typeof parsed.targetFingerprint === "string" && parsed.targetFingerprint
            ? parsed.targetFingerprint.toLowerCase()
            : undefined,
      };
    }
  } catch {
    // 兼容旧版纯文本待重试标记
  }
  return { message: raw };
}

type PendingWipeCheckOutcome =
  | { status: "clear" }
  | { status: "unbound"; message: string }
  | { status: "bound"; message: string };

const UNBOUND_PENDING_WIPE_MESSAGE =
  "检测到旧版未绑定目标代次或指纹的残留清理标记，为防止误删当前已有身份已暂停自动清理。请点击「忽略旧清理标记并继续打开」恢复进入当前身份。";

function inspectAndPrunePendingWipeRetry(
  profileId: string,
  gate: { exists: boolean; workspaceEpoch: string } | null,
): PendingWipeCheckOutcome {
  try {
    if (typeof localStorage === "undefined") return { status: "clear" };
    const pendingKey = scopedProfileLsKey(PENDING_WIPE_RETRY_KEY, profileId);
    const pendingRaw = localStorage.getItem(pendingKey);
    if (!pendingRaw) return { status: "clear" };
    const rec = parsePendingWipeRetry(pendingRaw);
    if (
      gate &&
      gate.exists &&
      rec.targetEpoch &&
      gate.workspaceEpoch &&
      gate.workspaceEpoch !== rec.targetEpoch
    ) {
      localStorage.removeItem(pendingKey);
      return { status: "clear" };
    }
    if (gate && gate.exists && !rec.targetEpoch && !rec.targetFingerprint) {
      return { status: "unbound", message: UNBOUND_PENDING_WIPE_MESSAGE };
    }
    return { status: "bound", message: rec.message };
  } catch {
    return { status: "clear" };
  }
}

function makeOooChunkKey(chunk: FileChunkPayload): string {
  const tag = toHex(
    nobleSha256(new TextEncoder().encode(`${chunk.idx}|${chunk.totalChunks}|${chunk.nonceB64}|${chunk.ctB64}`)),
  ).slice(0, 12);
  return `${chunk.idx}:${tag}`;
}

interface IncomingFileEntry {
  storageId: string;
  manifest: FileManifestPayload;
  senderFpr: string;
  receivedIndices: Set<number>;
  consumedOooStorageIds: Set<string>;
  seenChunkKeys: Set<string>;
  msgId: number;
  msgKey: string;
  contactId: number | null;
  groupId: string | null;
  /** 接收加密大对象旁路清单时的规范化来源中继地址（防止切换中继后向错误中继请求 Blob） */
  sourceRelayUrl?: string;
  sessionEpoch?: number;
  writeToken?: number | null;
  finalizing?: boolean;
  completed?: boolean;
}
const ACK_TIMEOUT_MS = 15_000;
const DEFAULT_NET_LIMITS = {
  maxBlocks: 512,
  maxBlockBytes: 16384,
  maxBodyBytes: 2 * 1024 * 1024,
  syncMaxBytes: 1_500_000,
};

export interface RemoveRoomOptions {
  leaveServer?: boolean;
  deleteHistory?: boolean;
}

interface PendingAck {
  key: string;
  id: number;
  timer: ReturnType<typeof setTimeout>;
}

interface StoreValue {
  ready: boolean;
  initState: "loading" | "error" | "ready";
  initError: string | null;
  retryInit: () => void;
  pendingWipeUnbound: boolean;
  dismissStalePendingWipe: () => void;
  hasIdentity: boolean;
  gateHasPassphrase: boolean;
  demoMode: boolean;
  identity: Identity | null;
  unlocked: boolean;
  contacts: Contact[];
  groups: Group[];
  /** key: contactId 字符串 / "unknown" / 群 ID */
  messages: Record<string, Message[]>;
  partials: PartialMessage[];
  settings: AppSettings;
  updates: ReturnType<typeof useUpdater>;
  view: View;
  toasts: Toast[];

  relayUrl: string;
  relaySecret: string;
  relayError: string | null;
  relayStatus: RelayStatus;
  relayServerName: string;
  relayConnGen: number;
  relayHidden: boolean;
  relayServerHidden: boolean | null;
  relayDirectoryEnabled: boolean | null;
  relayVisibilityBusy: boolean;
  onlineFprs: string[];
  deviceId: string;
  deviceName: string;
  relayDeviceSyncEnabled: boolean;
  relayDeviceCount: number;
  relayDevices: RelayDeviceInfo[];
  relayStaleBundleInfo?: { localGen: number; serverGen: number } | null;
  unverifiedImportedGroupIds?: string[];
  pushWebhookUrl?: string;
  pushWebhookKind?: PushWebhookKind;
  pushWakeupSupported?: boolean;
  pushWakeupEnabledOnServer?: boolean;
  savePushWebhook?: (url: string | null, kind: PushWebhookKind) => Promise<RelayPushWebhookResult>;
  relayBlobBypass?: RelayBlobBypassInfo;
  relayQueueStats?: RelayQueueStats | null;
  relayQueueStatsUpdatedAt?: number | null;
  refreshRelayQueueStats?: () => Promise<RelayQueueStats | null>;
  refreshRelayDevices: () => Promise<RelayDeviceInfo[]>;
  renameRelayDevice: (name: string, targetDeviceId?: string) => Promise<boolean>;
  revokeRelayDevice: (targetDeviceId: string) => Promise<boolean>;
  incomingHistorySync: IncomingHistorySyncState | null;
  outgoingHistorySync: OutgoingHistorySyncState | null;
  requestHistorySync: (targetDeviceId: string, targetDeviceName?: string) => Promise<boolean>;
  approveHistorySync: () => Promise<void>;
  rejectHistorySync: (reason?: HistoryRejectReason) => Promise<void>;
  cancelHistorySync: (role: "responder" | "requester") => Promise<void>;
  dismissHistorySyncModal: (role: "responder" | "requester") => void;

  /* Serverless 单房间端点（Cloudflare Workers / Vercel，一部署一房间） */
  roomEndpoints: RoomEndpoint[];
  roomRuntimes: Record<string, RoomEndpointRuntime>;
  probeRelay: (url: string) => Promise<RelayHealthInfo>;
  probeRoom: (url: string) => Promise<RoomHealthInfo>;
  joinRoomEndpoint: (opts: {
    url: string;
    secret?: string;
    alias?: string;
    expectedPeerFpr?: string;
    note?: string;
  }) => Promise<RoomEndpoint>;
  updateRoomEndpoint: (
    endpointId: string,
    patch: { url: string; secret: string; name?: string; note?: string },
  ) => Promise<RoomEndpoint>;
  checkRoomApprovalStatus: (endpointId: string) => Promise<"pending" | "approved" | "rejected" | "expired">;
  cancelPendingRoomJoin: (endpointId: string) => Promise<void>;
  fetchPendingJoins: (endpointId: string) => Promise<PendingJoinSummary[]>;
  approveRoomJoin: (endpointId: string, targetFpr: string, expectedRequestedAt?: number) => Promise<void>;
  rejectRoomJoin: (endpointId: string, targetFpr: string, reason?: string, expectedRequestedAt?: number) => Promise<void>;
  kickRoomMemberAction: (endpointId: string, targetFpr: string) => Promise<void>;
  setRoomMemberRoleAction: (endpointId: string, targetFpr: string, role: "admin" | "member") => Promise<void>;
  removeRoomEndpoint: (endpointId: string, opts?: boolean | RemoveRoomOptions) => Promise<void>;
  reconnectRoomEndpoint: (endpointId: string) => void;
  endpointForContact: (contactId: number, preferredEndpointId?: string) => RoomEndpoint | undefined;
  endpointsForContact: (contactId: number) => RoomEndpoint[];
  endpointForGroup: (groupId: string) => RoomEndpoint | undefined;

  /* 密钥管理 v2（抗量子） */
  pqFpr: string | null;
  pqAnchor: string | null;
  myBundleHash?: string | null;
  prekeyGen?: number;
  prekeyLastRotatedAt?: number;
  retiringPrekeyCount?: number;
  myOrg: { org: string; role: string } | null;
  rotateKeys: (opts?: { graceDays?: number; silent?: boolean; confirmEvictRetiring?: boolean }) => Promise<void>;
  selfRevoke: (reason: string) => Promise<void>;
  revokeContact: (contactId: number, reason: string) => Promise<void>;
  createOrg: (name: string) => Promise<void>;
  issueCertTo: (contactId: number, role: "admin" | "member") => Promise<void>;
  contactSecurity: (contactId: number) => {
    pqFpr: string | null;
    pqAnchor: string | null;
    legacy: boolean;
    chain: { ok: boolean; role: string | null; org: string | null; reason?: string } | null;
    revoked: { by: string; reason: string } | null;
  };

  /* 完整加密身份备份（含 PGP 私钥 + PQ 密钥环 + 组织证书 + 吊销记录） */
  exportFullBackup: (backupPassphrase: string) => Promise<string>;
  importFullBackup: (backupJson: string, backupPassphrase: string, legacyPgpPassphrase?: string) => Promise<void>;

  setView: (v: View | ((prev: View) => View)) => void;
  toast: (text: string, kind?: Toast["kind"]) => void;
  refresh: () => Promise<void>;

  createIdentity: (opts: {
    name: string;
    email: string;
    passphrase: string;
    curve: pgp.CurveId;
    wipePassphrase?: string;
    failedWipeLimit?: number;
  }) => Promise<void>;
  importIdentityFlow: (armored: string, passphrase: string, newLocalPassphrase?: string) => Promise<void>;
  unlock: (passphrase: string) => Promise<void>;
  lock: () => void;
  changePass: (oldPass: string, newPass: string) => Promise<void>;

  /* 锁定与数据保护（抹除口令 + 连续输错自动抹除） */
  wipeProtection: WipeProtectionStatus;
  setWipePassphrase: (mainPassphrase: string, newWipePassphrase: string) => Promise<void>;
  clearWipePassphrase: (mainPassphrase: string) => Promise<void>;
  setFailedWipeLimit: (mainPassphrase: string, limit: number) => Promise<void>;

  /* 分片端到端加密文件/图片传输（PigeonFile v1） */
  fileTransfers: Record<string, FileTransferState>;
  sendFile: (
    target: {
      contact?: Contact;
      group?: Group;
      preferredEndpointId?: string;
      expectedSenderFpr?: string;
      expectedPeerFpr?: string;
    },
    file:
      | File
      | { name: string; type?: string; data: Blob | Uint8Array }
      | {
          name: string;
          type?: string;
          size: number;
          sha256?: string;
          streamReadChunk: (idx: number) => Promise<Uint8Array>;
        },
    opts?: { caption?: string; autoDownloadOffline?: boolean; createdAt?: number },
  ) => Promise<{
    fileId: string;
    storageId?: string;
    offlineBlob?: Blob;
    offlineFileName?: string;
    exportedPath?: string | null;
    cancelled?: boolean;
    /** 本机新附件副本是否已完成完整性复核并可安全替换旧副本（流式重试终验失败或锁屏中止时为 false） */
    localCopyReady?: boolean;
    deliveryKind?: "native" | "fsa" | "blob-download";
  }>;
  cancelFileTransfer: (fileId: string) => void;
  retryIncomingFileDownload?: (storageId: string) => Promise<void>;
  pruneExpiredRetiringKeys?: (nowMs?: number) => Promise<boolean>;
  importOfflineEncryptedFile: (rawOrFile: File | string, contextContactId: number | null) => Promise<void>;
  saveAttachmentFile: (
    storageId: string,
    name: string,
    mime: string,
    expect?: AttachmentVerifyExpectation,
  ) => Promise<string | null>;
  loadAttachmentPreviewUrl: (
    storageId: string,
    mime: string,
    expect?: AttachmentVerifyExpectation,
  ) => Promise<string | null>;

  addContactFromKey: (
    armored: string,
    name?: string,
    opts?: { expectedFpr?: string; requirePgpSig?: boolean; skipSync?: boolean; skipIfDeletedAtOrAfter?: number },
  ) => Promise<Contact>;
  addContactByFingerprint: (
    fpr: string,
    opts?: { expectedRelayUrl?: string; expectedConnGen?: number },
  ) => Promise<Contact>;
  renameContact: (id: number, name: string) => Promise<void>;
  setContactVerified: (id: number, verified: boolean) => Promise<void>;
  deleteContact: (id: number) => Promise<void>;

  sendMessage: (contact: Contact, text: string, preferredEndpointId?: string) => Promise<void>;
  sendGroupMessage: (group: Group, text: string, opts?: { createdAt?: number }) => Promise<void>;
  retryMessage: (msg: Message) => Promise<void>;
  receivePaste: (text: string, contextContactId: number | null) => Promise<ReceiveReport>;
  clearPartial: (msgId: string) => Promise<void>;

  connectRelay: (
    url: string,
    secret?: string,
    opts?: { hidden?: boolean; inviterFpr?: string; expectedBundleHash?: string },
  ) => void;
  disconnectRelay: () => void;
  getRelayHiddenForUrl: (url: string) => boolean;
  setRelayHidden: (hidden: boolean, targetUrl?: string) => Promise<boolean>;
  listRelayDirectory: (opts?: {
    query?: string;
    limit?: number;
    offset?: number;
    signal?: AbortSignal;
    expectedRelayUrl?: string;
    expectedConnGen?: number;
  }) => Promise<RelayDirectoryResult>;
  addContactFromRelayDirectory: (
    fpr: string,
    opts?: { expectedRelayUrl?: string; expectedConnGen?: number },
  ) => Promise<Contact>;
  isOnline: (fpr: string | null | undefined) => boolean;
  createGroup: (
    name: string,
    contactIds: number[],
    opts?: { expectedRelayUrl?: string; expectedConnGen?: number },
  ) => Promise<void>;
  addGroupMember: (groupId: string, contactId: number) => Promise<void>;
  leaveGroup: (groupId: string, opts?: RemoveRoomOptions) => Promise<void>;

  setSetting: (key: keyof AppSettings, value: number | string | boolean) => Promise<void>;
  wipeData: () => Promise<void>;

  /** 持久化加密的会话已读水位（按 convKey "chat:<id>" / "group:<id>" 索引） */
  readWatermarks: ReadWatermarkMap;
  readWatermarksReady: boolean;
  markConversationRead: (convKey: string, explicitWatermark?: ReadWatermark) => void;
  recordBackfilledUnread: (convKey: string, msgIds: number[]) => void;
  isHistorySyncedMessageId: (msgId: number) => boolean;

  /* 多身份物理沙箱与本机安全防护态势（严格单活切换） */
  profiles: ProfileSummary[];
  activeProfileId: string;
  securityPosture: SecurityPosture | null;
  refreshSecurityPosture: () => Promise<SecurityPosture | null>;
  switchProfile: (profileId: string) => Promise<void>;
  createProfile: (label?: string) => Promise<ProfileSummary>;
  renameProfileLabel: (profileId: string, label: string) => Promise<ProfileSummary>;
  deleteProfile: (profileId: string) => Promise<void>;
}

const StoreCtx = createContext<StoreValue | null>(null);

export function useStore(): StoreValue {
  const v = useContext(StoreCtx);
  if (!v) throw new Error("Store 未初始化");
  return v;
}

const RELAY_TOKEN_PREFIX = "pigeon-relay-token:";
const ROOM_TOKEN_PREFIX = "pigeon-room-token:";
const ENCRYPTED_TOKENS_KEY = "session_tokens_v1";
const RELAY_VISIBILITY_SETTING = "relayVisibilityEnc";
const PUSH_WEBHOOK_SETTING = "pushWebhookEnc";
const READ_RECEIPT_WATERMARKS_SETTING = "pigeon_read_receipt_watermarks_v1";
const READ_RECEIPTS_SETTING = "readReceipts";
const DESKTOP_NOTIFICATIONS_SETTING = "desktopNotifications";
const UPDATE_DOWNLOAD_MODE_SETTING = "updateDownloadMode";
const COMPRESS_IMAGES_SETTING = "compressImages";
const USE_RELAY_BLOB_BYPASS_SETTING = "useRelayBlobBypass";
const AUTO_ROTATE_PREKEY_DAYS_SETTING = "autoRotatePrekeyDays";
const PREKEY_GRACE_DAYS_SETTING = "prekeyGraceDays";
const PAD_SEALED_MESSAGES_SETTING = "padSealedMessages";
const PREKEY_LAST_ROTATED_SETTING = "pigeon_prekey_last_rotated_at_v1";
const PENDING_ATTACHMENT_DELIVERIES_SETTING = "pendingAttachmentDeliveriesEnc";
const PENDING_ATTACHMENT_DELETIONS_SETTING = "pendingAttachmentDeletionsEnc";
const MAX_PENDING_ATTACHMENT_DELETIONS = 2000;
function roomEndpointVersionKey(ep: RoomEndpoint | undefined | null): string | null {
  return ep ? `${ep.url}|${ep.secret}|${ep.revision ?? 0}` : null;
}

const MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES = 500;
const PENDING_ATTACHMENT_DELIVERY_TTL_MS = 8 * 86_400_000;

interface PendingAttachmentDeliveryRecord {
  targetKey: string;
  msgRecordId: number;
  manifestMsgId: string;
  relayUrl: string | null;
  deliveryMode: "blob" | "chunked";
  multiPacket: boolean;
  sending: boolean;
  /** Round-6 Important A & Minor 4: 显式标记全部子包回执已收齐但尚待 SQLite 提交 sent，提交成功前始终保留于快照防止交错写入丢弃 */
  completedAwaitingSentCommit?: boolean;
  /** Round-6 Important B: 回执剩余集合单调版本号，与 persistedReceiptVersion 配合禁止旧快照提前落定 queued */
  receiptVersion: number;
  persistedReceiptVersion: number;
  /** Round-7 Important B: 该附件的基础路由追踪记录是否至少成功落盘至主快照 pendingAttachmentDeliveriesEnc 一次（未落盘基础路由前严禁提交 queued） */
  baseTrackerPersisted: boolean;
  /** Round-8 Important: 末包已获 ACK 但父消息尚未落定 queued/sent 前的保护标志，禁止被 500 项容量淘汰或截断 */
  finalizing?: boolean;
  trackedPacketMsgIds: Set<string>;
  remainingQueuedMsgIds: Set<string>;
  deliveredMsgIds: Set<string>;
  createdAt: number;
}

interface SerializedPendingAttachmentDelivery {
  sid: string;
  targetKey: string;
  msgRecordId: number;
  manifestMsgId: string;
  relayUrl: string | null;
  deliveryMode?: "blob" | "chunked";
  multiPacket: boolean;
  completedAwaitingSentCommit?: boolean;
  remainingQueuedMsgIds: string[];
  createdAt: number;
}

function serializePendingAttachmentDeliveries(
  map: Map<string, PendingAttachmentDeliveryRecord>,
  protectedSids?: Set<string>,
  now = Date.now(),
): { json: string; includedSids: Set<string> } {
  const completedEntries: SerializedPendingAttachmentDelivery[] = [];
  const finalizingEntries: SerializedPendingAttachmentDelivery[] = [];
  const pendingEntries: SerializedPendingAttachmentDelivery[] = [];
  for (const [sid, rec] of map.entries()) {
    if (rec.sending) continue;
    const isCompletedPendingCommit = rec.completedAwaitingSentCommit === true;
    const isProtectedPending = !isCompletedPendingCommit && (rec.finalizing === true || protectedSids?.has(sid) === true);
    if (!isCompletedPendingCommit && rec.remainingQueuedMsgIds.size === 0) continue;
    if (!isCompletedPendingCommit && !isProtectedPending && now - rec.createdAt > PENDING_ATTACHMENT_DELIVERY_TTL_MS) continue;
    const item: SerializedPendingAttachmentDelivery = {
      sid,
      targetKey: rec.targetKey,
      msgRecordId: rec.msgRecordId,
      manifestMsgId: rec.manifestMsgId,
      relayUrl: rec.relayUrl,
      deliveryMode: rec.deliveryMode,
      multiPacket: rec.multiPacket,
      ...(isCompletedPendingCommit ? { completedAwaitingSentCommit: true } : {}),
      remainingQueuedMsgIds: isCompletedPendingCommit ? [] : [...rec.remainingQueuedMsgIds],
      createdAt: rec.createdAt,
    };
    if (isCompletedPendingCommit) completedEntries.push(item);
    else if (isProtectedPending) finalizingEntries.push(item);
    else pendingEntries.push(item);
  }
  // Round-8/9 Important: 瞬态待提交 sent 与尚在落定父状态的保护记录独立完整保留，不挤占已落定 queued 记录的 500 项配额；
  // 已落定记录按 createdAt 升序保留最新 500 条，且 finalizingEntries 置于末尾避免解锁后最新附件排在最前被优先淘汰；仅将实际入选的 sid 纳入 includedSids
  pendingEntries.sort((a, b) => a.createdAt - b.createdAt);
  finalizingEntries.sort((a, b) => a.createdAt - b.createdAt);
  const boundedPending =
    pendingEntries.length > MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES
      ? pendingEntries.slice(pendingEntries.length - MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES)
      : pendingEntries;
  const finalEntries = [...completedEntries, ...boundedPending, ...finalizingEntries];
  const includedSids = new Set<string>(finalEntries.map((e) => e.sid));
  return { json: JSON.stringify(finalEntries), includedSids };
}

function parsePendingAttachmentDeliveries(
  raw: string,
  now = Date.now(),
): Map<string, PendingAttachmentDeliveryRecord> {
  const out = new Map<string, PendingAttachmentDeliveryRecord>();
  try {
    const arr = JSON.parse(raw) as unknown;
    if (!Array.isArray(arr)) return out;
    for (const item of arr) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const r = item as Record<string, unknown>;
      const sid = typeof r.sid === "string" ? r.sid.trim() : "";
      const targetKey = typeof r.targetKey === "string" ? r.targetKey.trim() : "";
      const msgRecordId =
        typeof r.msgRecordId === "number" && Number.isSafeInteger(r.msgRecordId) && r.msgRecordId > 0
          ? r.msgRecordId
          : 0;
      const manifestMsgId = typeof r.manifestMsgId === "string" ? r.manifestMsgId.trim() : "";
      const relayUrl = typeof r.relayUrl === "string" && r.relayUrl.trim() ? r.relayUrl.trim() : null;
      const multiPacket = r.multiPacket === true;
      const completedAwaitingSentCommit = r.completedAwaitingSentCommit === true;
      const deliveryMode: "blob" | "chunked" =
        r.deliveryMode === "blob" || r.deliveryMode === "chunked"
          ? r.deliveryMode
          : multiPacket
            ? "chunked"
            : "blob";
      const createdAt =
        typeof r.createdAt === "number" && Number.isFinite(r.createdAt) && r.createdAt > 0
          ? Math.floor(r.createdAt)
          : now;
      const remRaw = Array.isArray(r.remainingQueuedMsgIds)
        ? r.remainingQueuedMsgIds.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
        : [];
      if (!sid || !targetKey || !msgRecordId || !manifestMsgId) continue;
      if (!completedAwaitingSentCommit && remRaw.length === 0) continue;
      if (!completedAwaitingSentCommit && now - createdAt > PENDING_ATTACHMENT_DELIVERY_TTL_MS) continue;
      const remainingSet = completedAwaitingSentCommit ? new Set<string>() : new Set(remRaw);
      const trackedSet = completedAwaitingSentCommit
        ? new Set<string>()
        : new Set<string>([manifestMsgId, ...remainingSet]);
      out.set(sid, {
        targetKey,
        msgRecordId,
        manifestMsgId,
        relayUrl,
        deliveryMode,
        multiPacket: deliveryMode === "chunked" || multiPacket,
        sending: false,
        ...(completedAwaitingSentCommit ? { completedAwaitingSentCommit: true } : {}),
        receiptVersion: 1,
        persistedReceiptVersion: 1,
        baseTrackerPersisted: true,
        trackedPacketMsgIds: trackedSet,
        remainingQueuedMsgIds: remainingSet,
        deliveredMsgIds: new Set(),
        createdAt,
      });
    }
  } catch {
    return new Map();
  }
  return out;
}

type ReceiptWatermark = { lastReadCreatedAt: number; lastReadMsgId: number };
type ReceiptWatermarkMap = Record<string, ReceiptWatermark>;

function isMessageAfterReceiptWatermark(
  msg: Pick<Message, "id" | "createdAt">,
  wm: ReceiptWatermark | undefined,
): boolean {
  if (!wm || (wm.lastReadCreatedAt <= 0 && wm.lastReadMsgId <= 0)) return true;
  if (msg.createdAt > wm.lastReadCreatedAt) return true;
  if (msg.createdAt === wm.lastReadCreatedAt && msg.id > wm.lastReadMsgId) return true;
  return false;
}

function parseReceiptWatermarks(raw: string): ReceiptWatermarkMap {
  const out: ReceiptWatermarkMap = {};
  try {
    const obj = JSON.parse(raw) as unknown;
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return out;
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (!/^\d+$/.test(k) || !v || typeof v !== "object" || Array.isArray(v)) continue;
      const rec = v as Record<string, unknown>;
      const ts = typeof rec.lastReadCreatedAt === "number" && Number.isFinite(rec.lastReadCreatedAt) && rec.lastReadCreatedAt >= 0
        ? Math.floor(rec.lastReadCreatedAt)
        : 0;
      const id = typeof rec.lastReadMsgId === "number" && Number.isFinite(rec.lastReadMsgId) && rec.lastReadMsgId >= 0
        ? Math.floor(rec.lastReadMsgId)
        : 0;
      out[k] = { lastReadCreatedAt: ts, lastReadMsgId: id };
    }
  } catch {
    // 损坏时安全回退为空，由既有已读水位重建基线
  }
  return out;
}
const ROOM_BOUND_GROUP_IDS_SETTING = "room_bound_group_ids_v1";
const UNVERIFIED_IMPORTED_GROUPS_SETTING = "unverified_imported_groups_v1";
const HISTORY_RELAY_ACK_TIMEOUT_MS = 15_000;
const WORKSPACE_SYNC_CHANNEL = "pigeon-workspace-sync-v1";
const WORKSPACE_SYNC_LS_KEY = "pigeon-workspace-sync-event";
const MAX_OOO_TOTAL_BYTES = 32 * 1024 * 1024; // 乱序密文分片全局内存上限 32 MiB（覆盖单页 64 帧重连突发）
const DEFAULT_PROFILE_ID = "default";

/** 按 profileId 隔离身份相关的 localStorage 键名；default 保持原键名以零损兼容旧版存储 */
function scopedProfileLsKey(baseKey: string, profileId: string): string {
  if (!profileId || profileId === DEFAULT_PROFILE_ID) return baseKey;
  return `pigeon:${profileId}:${baseKey}`;
}

function clearProfileScopedLsKeys(profileId: string): void {
  try {
    if (typeof localStorage === "undefined") return;
    if (!profileId || profileId === DEFAULT_PROFILE_ID) {
      localStorage.removeItem(PENDING_WIPE_RETRY_KEY);
      localStorage.removeItem(WORKSPACE_SYNC_LS_KEY);
      return;
    }
    const prefix = `pigeon:${profileId}:`;
    const toRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith(prefix)) toRemove.push(k);
    }
    for (const k of toRemove) localStorage.removeItem(k);
  } catch {
    // 忽略无 localStorage 环境
  }
}
const BACKUP_MIN_ITERS = 10_000;
const BACKUP_MAX_ITERS = 1_000_000;
const tokenKey = (url: string, fpr: string) => `${RELAY_TOKEN_PREFIX}${url}:${fpr}`;
const roomTokenKey = (url: string, fpr: string) => `${ROOM_TOKEN_PREFIX}${url}:${fpr}`;

interface StoredRelaySecretRecord {
  v: 1;
  url: string;
  secret: string;
  hidden?: boolean;
}

function encodeRelaySecretRecord(canonicalUrl: string, secret: string, hidden = false): string {
  return JSON.stringify({
    v: 1,
    url: canonicalUrl,
    secret,
    hidden: Boolean(hidden),
  } satisfies StoredRelaySecretRecord);
}

function encodeRelayVisibilityMap(map: Map<string, boolean>): string {
  const obj: Record<string, boolean> = {};
  for (const [rawUrl, hidden] of map.entries()) {
    if (!rawUrl || typeof hidden !== "boolean") continue;
    obj[rawUrl] = hidden;
  }
  return JSON.stringify(obj);
}

function parseRelayVisibilityMap(raw: string): Map<string, boolean> {
  const out = new Map<string, boolean>();
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return out;
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v !== "boolean") continue;
      try {
        const canonical = normalizeRelayUrl(k, { allowInsecure: true });
        out.set(canonical, v);
      } catch {
        // 忽略非法 URL 键
      }
    }
  } catch {
    // 忽略损坏 JSON
  }
  return out;
}

function visibilityMapToRecord(map: Map<string, boolean>): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const [k, v] of map.entries()) out[k] = v;
  return out;
}

interface SessionWriteGuard {
  startEpoch: number;
  writeToken: number | null;
  assertActive?: () => void;
}

function parseRelaySecretRecord(raw: string): StoredRelaySecretRecord | null {
  try {
    const parsed = JSON.parse(raw) as Partial<StoredRelaySecretRecord>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      parsed.v !== 1 ||
      typeof parsed.url !== "string" ||
      typeof parsed.secret !== "string"
    ) {
      return null;
    }
    const url = normalizeRelayUrl(parsed.url, { allowInsecure: true });
    return {
      v: 1,
      url,
      secret: parsed.secret,
      ...(typeof parsed.hidden === "boolean" ? { hidden: parsed.hidden } : {}),
    };
  } catch {
    // 拒绝任何未绑定 URL 的旧版裸口令记录，杜绝跨中继复用口令
    return null;
  }
}

function decodeRelaySecretRecord(raw: string, expectedCanonicalUrl: string): string {
  if (!expectedCanonicalUrl) return "";
  const parsed = parseRelaySecretRecord(raw);
  if (!parsed) return "";
  try {
    const targetUrl = normalizeRelayUrl(expectedCanonicalUrl, { allowInsecure: true });
    if (parsed.url !== targetUrl) return "";
    return parsed.secret;
  } catch {
    return "";
  }
}

function clearAllStoredTokens(profileId = DEFAULT_PROFILE_ID): { ok: boolean; error?: string } {
  try {
    if (typeof localStorage === "undefined") return { ok: true };
    const toRemove: string[] = [];
    const scopedPrefix = profileId && profileId !== DEFAULT_PROFILE_ID ? `pigeon:${profileId}:` : null;
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k) continue;
      if (scopedPrefix) {
        if (k.startsWith(scopedPrefix) && (k.includes(RELAY_TOKEN_PREFIX) || k.includes(ROOM_TOKEN_PREFIX))) {
          toRemove.push(k);
        }
      } else if (k.startsWith(RELAY_TOKEN_PREFIX) || k.startsWith(ROOM_TOKEN_PREFIX)) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) localStorage.removeItem(k);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

async function deriveBackupKey(passphrase: string, salt: Uint8Array, iters = 310_000): Promise<Uint8Array> {
  if (!Number.isInteger(iters) || iters < BACKUP_MIN_ITERS || iters > BACKUP_MAX_ITERS) {
    throw new Error("备份 KDF 迭代次数超出安全边界");
  }
  const raw = new TextEncoder().encode(passphrase);
  const km = await crypto.subtle.importKey("raw", raw as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

/** P1-29: 仅规范化协议与主机大小写，保留路径大小写隔离语义 */
function roomContextId(ep: Pick<RoomEndpoint, "url">): string {
  return `room:${normalizeRoomHttpUrl(ep.url, { allowInsecure: true })}`;
}

/** P1-16: 经典中继私聊稳定签名上下文域 */
function relayDmContextId(fprA: string, fprB: string): string {
  const [a, b] = [normalizeFpr(fprA), normalizeFpr(fprB)].sort();
  return `relay-dm:${a}:${b}`;
}

/** P1-11: 按最差投递状态聚合多包结果（failed > partial > queued > sent） */
function worstDeliveryStatus(a: Message["status"], b: Message["status"]): Message["status"] {
  const rank: Record<Message["status"], number> = {
    read: 0,
    sent: 0,
    queued: 1,
    partial: 2,
    failed: 3,
    sending: 1,
    local: 0,
  };
  return rank[b] > rank[a] ? b : a;
}

export interface StoreProviderProps {
  children: React.ReactNode;
  roomFetch?: typeof fetch;
  roomSocketFactory?: (url: string) => WebSocketLike;
  /** 仅限受控集成测试显式开启非回环明文房间地址；生产入口始终为 false（P1-06） */
  allowInsecureRoomUrls?: boolean;
}

export function StoreProvider({ children, roomFetch, roomSocketFactory, allowInsecureRoomUrls = false }: StoreProviderProps) {
  const demoMode = isDemoMode();
  const [ready, setReady] = useState(false);
  const [initState, setInitState] = useState<"loading" | "error" | "ready">("loading");
  const [initError, setInitError] = useState<string | null>(null);
  const [pendingWipeUnbound, setPendingWipeUnbound] = useState(false);
  const [initSeq, setInitSeq] = useState(0);
  const [profiles, setProfiles] = useState<ProfileSummary[]>(() => [
    { id: DEFAULT_PROFILE_ID, label: "默认身份", fingerprintPrefix: null, createdAt: 0, lastUsedAt: 0 },
  ]);
  const [activeProfileId, setActiveProfileId] = useState<string>(DEFAULT_PROFILE_ID);
  const activeProfileIdRef = useRef<string>(DEFAULT_PROFILE_ID);
  const [securityPosture, setSecurityPosture] = useState<SecurityPosture | null>(null);
  const profileSwitchChainRef = useRef<Promise<unknown>>(Promise.resolve());
  const [gateStatus, setGateStatus] = useState<IdentityGateStatus>({
    exists: false,
    hasPassphrase: false,
    workspaceEpoch: "",
  });
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [unlocked, setUnlocked] = useState(false);
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [messages, setMessages] = useState<Record<string, Message[]>>({});
  const [partials, setPartials] = useState<PartialMessage[]>([]);
  const [settings, setSettingsState] = useState<AppSettings>(DEFAULT_SETTINGS);
  const updates = useUpdater(ready && initState === "ready" && unlocked && gateStatus.exists && !!identity, demoMode, settings);
  const resetUpdates = updates.reset;
  const [view, setView] = useState<View>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);

  const [relayUrl, setRelayUrl] = useState("");
  const [relaySecret, setRelaySecret] = useState("");
  const [relayError, setRelayError] = useState<string | null>(null);
  const [relayStatus, setRelayStatus] = useState<RelayStatus>("disconnected");
  const [relayServerName, setRelayServerName] = useState("");
  const [relayConnGen, setRelayConnGen] = useState(0);
  const [relayHidden, setRelayHiddenState] = useState(false);
  const [relayServerHidden, setRelayServerHidden] = useState<boolean | null>(null);
  const [relayDirectoryEnabled, setRelayDirectoryEnabled] = useState<boolean | null>(null);
  const [relayVisibilityBusy, setRelayVisibilityBusy] = useState(false);
  const [relayVisibilityMap, setRelayVisibilityMap] = useState<Record<string, boolean>>({});
  const [onlineFprs, setOnlineFprs] = useState<string[]>([]);
  const [deviceId, setDeviceId] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [relayDeviceSyncEnabled, setRelayDeviceSyncEnabled] = useState(false);
  const [relayDeviceCount, setRelayDeviceCount] = useState(0);
  const [relayDevices, setRelayDevices] = useState<RelayDeviceInfo[]>([]);
  const [relayStaleBundleInfo, setRelayStaleBundleInfo] = useState<{ localGen: number; serverGen: number } | null>(null);
  const relayStaleBundleInfoRef = useRef<{ localGen: number; serverGen: number } | null>(null);
  const setRelayStaleBundleInfoSynced = useCallback((info: { localGen: number; serverGen: number } | null) => {
    relayStaleBundleInfoRef.current = info;
    setRelayStaleBundleInfo(info);
  }, []);
  const pendingRelayInviteRef = useRef<{
    url: string;
    inviterFpr: string;
    expectedBundleHash?: string;
  } | null>(null);
  const [pushWebhookUrl, setPushWebhookUrl] = useState("");
  const [pushWebhookKind, setPushWebhookKind] = useState<PushWebhookKind>("bark");
  const [pushWakeupSupported, setPushWakeupSupported] = useState(false);
  const [pushWakeupEnabledOnServer, setPushWakeupEnabledOnServer] = useState(false);
  const [relayBlobBypass, setRelayBlobBypass] = useState<RelayBlobBypassInfo>({ enabled: false, maxBytes: 0 });
  const [relayQueueStats, setRelayQueueStats] = useState<RelayQueueStats | null>(null);
  const [relayQueueStatsUpdatedAt, setRelayQueueStatsUpdatedAt] = useState<number | null>(null);
  const [prekeyLastRotatedAt, setPrekeyLastRotatedAt] = useState<number>(0);
  const prekeyLastRotatedAtRef = useRef<number>(0);
  const prekeyPolicyVersionRef = useRef<number>(0);
  const autoRotateInFlightRunRef = useRef<number | null>(null);
  const autoRotateSeqRef = useRef<number>(0);
  const pruneRetiringInFlightRunRef = useRef<number | null>(null);
  const pruneRetiringSeqRef = useRef<number>(0);
  const [prekeyMetaVersion, setPrekeyMetaVersion] = useState(0);
  const [unverifiedImportedGroupIds, setUnverifiedImportedGroupIds] = useState<string[]>([]);
  const [incomingHistorySync, setIncomingHistorySync] = useState<IncomingHistorySyncState | null>(null);
  const [outgoingHistorySync, setOutgoingHistorySync] = useState<OutgoingHistorySyncState | null>(null);

  const [roomEndpoints, setRoomEndpoints] = useState<RoomEndpoint[]>([]);
  const [roomRuntimes, setRoomRuntimes] = useState<Record<string, RoomEndpointRuntime>>({});
  const [wipeProtection, setWipeProtection] = useState<WipeProtectionStatus>({
    hasWipePassphrase: false,
    failedWipeLimit: 0,
    failedUnlockCount: 0,
  });
  const [fileTransfers, setFileTransfers] = useState<Record<string, FileTransferState>>({});
  const [fileTransferIdleSeq, setFileTransferIdleSeq] = useState(0);

  const toastSeq = useRef(0);
  const toastTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const relayClientRef = useRef<RelayClient | null>(null);
  const endpointManagerRef = useRef<EndpointManager | null>(null);
  const sentAcksRef = useRef<Map<string, PendingAck>>(new Map());
  const packetAckWaitersRef = useRef<
    Map<
      string,
      {
        resolve: (status: Message["status"]) => void;
        reject: (err: Error) => void;
        timer: ReturnType<typeof setTimeout>;
      }
    >
  >(new Map());
  const presenceTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const startupTimersRef = useRef<Array<ReturnType<typeof setTimeout>>>([]);
  // 抗量子公开元数据与已签名公开密钥束缓存（Phase 4: 私钥字段与 localDek 严格驻留 Rust/pqSession，绝不进入 React store）
  const pqMetaRef = useRef<pqSession.PqPublicMeta | null>(null);
  const myBundleRef = useRef<BundleV2 | null>(null);
  const bundlePgpSigRef = useRef<{ cacheKey: string; sig: string } | null>(null);
  const sessionPassRef = useRef<string>("");
  const sessionEpochRef = useRef<number>(0);
  const workspaceEpochRef = useRef<string>("");
  const instanceIdRef = useRef<string>(`tab-${Math.random().toString(36).slice(2)}-${Date.now()}`);
  const identityMutexRef = useRef<Promise<unknown>>(Promise.resolve());
  const endpointWriteChainRef = useRef<Promise<unknown>>(Promise.resolve());
  const endpointManagerSessionRef = useRef<{ startEpoch: number; writeToken: number | null } | null>(null);
  const inFlightAbortersRef = useRef<Set<AbortController>>(new Set());
  const sessionTokensRef = useRef<Map<string, string>>(new Map());
  const outgoingTargetMapRef = useRef<
    Map<
      string,
      {
        endpointId: string | null;
        endpointVersion?: string | null;
        viaRelay: boolean;
        relayUrl: string | null;
        createdAt: number;
        recipientBundleGens: Record<string, number>;
        groupMembersKey?: string;
      }
    >
  >(new Map());
  const wipeVerifierRawRef = useRef<string | null>(null);
  const wipeProtectionRef = useRef<WipeProtectionStatus>({
    hasWipePassphrase: false,
    failedWipeLimit: 0,
    failedUnlockCount: 0,
  });
  wipeProtectionRef.current = wipeProtection;
  const fileAbortersRef = useRef<Map<string, AbortController>>(new Map());
  const relayConfigSeqRef = useRef<number>(0);
  const relayConnGenRef = useRef<number>(0);
  const relayVisibilitySeqRef = useRef<number>(0);
  const relayExplicitDiscoverableRef = useRef<{ url: string; discoverable: boolean } | null>(null);
  const relaySettingsChainRef = useRef<Promise<unknown>>(Promise.resolve());
  const enqueueRelaySettingsWrite = useCallback((fn: () => Promise<boolean>): Promise<boolean> => {
    const run = relaySettingsChainRef.current.then(fn, fn);
    relaySettingsChainRef.current = run.catch(() => false);
    return run;
  }, []);
  const relayVisibilityMapRef = useRef<Map<string, boolean>>(new Map());
  const relayHiddenRef = useRef<boolean>(false);
  const relayPublishedBundlesRef = useRef<Map<string, { generation: number; hash: string }>>(new Map());
  const relayPendingBundleSyncRef = useRef<{ generation: number; hash: string } | null>(null);
  const statusPollAbortersRef = useRef<Map<string, AbortController>>(new Map());
  const statusPollInFlightRef = useRef<
    Map<string, { key: string; promise: Promise<"pending" | "approved" | "rejected" | "expired"> }>
  >(new Map());
  const sendFileRef = useRef<StoreValue["sendFile"]>(async () => {
    throw new Error("文件发送模块尚未就绪");
  });
  /** 已被取消或所属会话已删除的存储槽集合：阻断任何晚到分片重建残片（P1-07） */
  const tombstonedStorageIdsRef = useRef<Set<string>>(new Set());
  /** R3-P2-01 & R6-P2-02: 持久化有界工作区级同步图片删除墓碑（key -> expiresAtMs，8天TTL / 512条上限）+ 单调版本号 */
  const persistedSyncImgTombstonesRef = useRef<Map<string, number>>(new Map());
  const syncImgTombstoneVersionRef = useRef<number>(0);
  const syncImgTombstoneWriteChainRef = useRef<Promise<unknown>>(Promise.resolve());
  /** 按 storageId 串行化入站分片落盘与最终校验，杜绝同槽并发分片乱序覆盖进度与 ready 状态（P0-10） */
  const fileSlotQueueRef = useRef<Map<string, Promise<unknown>>>(new Map());
  /** 会话删除单调代次与范围事件日志：捕获并发删除联系人/群聊期间在途的 OOO upsert 并立即回滚（P1-07） */
  const convDeleteGenRef = useRef<number>(0);
  const deletedConvEventsRef = useRef<
    Array<{ gen: number; contactId: number | null; contactFpr: string; groupId: string | null }>
  >([]);
  const unlockedRef = useRef<boolean>(false);
  unlockedRef.current = unlocked;
  /** 全局活跃写会话令牌：每次解锁/建身份分配唯一令牌，锁屏或卸载即刻吊销（NEW8-P1-01） */
  const activeWriteTokenRef = useRef<number | null>(null);
  const activateWriteSession = useCallback((): number => {
    endActiveWriteSession(activeWriteTokenRef.current);
    const token = beginActiveWriteSession();
    activeWriteTokenRef.current = token;
    return token;
  }, []);
  useEffect(() => {
    return () => {
      endActiveWriteSession(activeWriteTokenRef.current);
      activeWriteTokenRef.current = null;
    };
  }, []);
  const processedControlIdsRef = useRef<Set<string>>(new Set());
  const completedChunkKeysRef = useRef<Set<string>>(new Set());
  const incomingFilesRef = useRef<Map<string, IncomingFileEntry>>(new Map());
  /** 按任务实例跟踪在途入站 PGB1 旁路下载，并实施并发数 + 总字节双限流与 429 自动退避重排（I-3 / I-7） */
  const bypassDownloadsInFlightRef = useRef<
    Map<string, { runId: number; client: RelayClient | null; connGen: number; abortCtrl: AbortController; blobSize: number }>
  >(new Map());
  const bypassDownloadQueueRef = useRef<
    Array<{
      storageId: string;
      entry: IncomingFileEntry;
      opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null; resumeKey?: string; attempt?: number };
    }>
  >([]);
  const bypassDownloadRetryTimersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  /** I-7: 按「身份指纹|中继地址」隔离的 429 冷却截止时间戳，同账号同源重连时保留未过期冷却 */
  const bypassRateLimitUntilRef = useRef<Map<string, number>>(new Map());
  const bypassRateLimitTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const bypassDownloadSeqRef = useRef<number>(0);
  const autoResumedBypassKeysRef = useRef<Set<string>>(new Set());
  const bypassRateLimitKey = useCallback((relayUrl?: string | null): string => {
    const fpr = normalizeFpr(identityRef.current?.fingerprint);
    const normUrl = relayUrl ? normalizeRelayUrl(relayUrl, { allowInsecure: true }) : "";
    return `${fpr}|${normUrl}`;
  }, []);
  const clearBypassDownloadScheduler = useCallback((onlyClient?: RelayClient | null) => {
    if (bypassRateLimitTimerRef.current) {
      clearTimeout(bypassRateLimitTimerRef.current);
      bypassRateLimitTimerRef.current = null;
    }
    if (!onlyClient) {
      bypassRateLimitUntilRef.current.clear();
      for (const t of bypassDownloadRetryTimersRef.current.values()) clearTimeout(t);
      bypassDownloadRetryTimersRef.current.clear();
      bypassDownloadQueueRef.current.length = 0;
      for (const task of bypassDownloadsInFlightRef.current.values()) task.abortCtrl.abort();
      bypassDownloadsInFlightRef.current.clear();
      return;
    }
    const now = Date.now();
    for (const [k, until] of [...bypassRateLimitUntilRef.current.entries()]) {
      if (until <= now) bypassRateLimitUntilRef.current.delete(k);
    }
    for (const task of bypassDownloadsInFlightRef.current.values()) {
      if (task.client === onlyClient) task.abortCtrl.abort();
    }
    for (const t of bypassDownloadRetryTimersRef.current.values()) clearTimeout(t);
    bypassDownloadRetryTimersRef.current.clear();
    bypassDownloadQueueRef.current.length = 0;
  }, []);
  /** 在途活跃文件传输计数：用于延迟后台自动 WFS 轮换/清理，避免与上传/下载撞车（I-4） */
  const activeFileTransfersRef = useRef<number>(0);
  const beginActiveFileTransfer = useCallback(() => {
    activeFileTransfersRef.current += 1;
  }, []);
  const endActiveFileTransfer = useCallback(() => {
    activeFileTransfersRef.current = Math.max(0, activeFileTransfersRef.current - 1);
    if (activeFileTransfersRef.current === 0) {
      setFileTransferIdleSeq((n) => n + 1);
    }
  }, []);
  /** 仅在同一解锁会话与同一活跃写令牌内跟随本标签页合法推进的 workspaceEpoch，跨标签页身份变更仍由旧 epoch 与写令牌严格拦截（I-4） */
  const resolveSameSessionWsEpoch = useCallback(
    (startEpoch: number, writeToken: number | null, fallbackWsEpoch: string): string => {
      if (
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current
      ) {
        return workspaceEpochRef.current || fallbackWsEpoch;
      }
      return fallbackWsEpoch;
    },
    [],
  );
  const withSameSessionEpochRetry = useCallback(
    async <T,>(
      startEpoch: number,
      writeToken: number | null,
      fallbackWsEpoch: string,
      fn: (wsEpoch?: string) => Promise<T>,
    ): Promise<T> => {
      const firstEpoch = resolveSameSessionWsEpoch(startEpoch, writeToken, fallbackWsEpoch);
      try {
        return await fn(firstEpoch || undefined);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const isEpochErr =
          (err instanceof Error && err.name === "WorkspaceEpochMismatchError") ||
          /工作区代次已变化|workspace.*epoch/i.test(msg);
        const latestEpoch = resolveSameSessionWsEpoch(startEpoch, writeToken, fallbackWsEpoch);
        if (
          isEpochErr &&
          sessionEpochRef.current === startEpoch &&
          activeWriteTokenRef.current === writeToken &&
          unlockedRef.current &&
          latestEpoch &&
          latestEpoch !== firstEpoch
        ) {
          return await fn(latestEpoch);
        }
        throw err;
      }
    },
    [resolveSameSessionWsEpoch],
  );
  /** 绑定旧中继的外发文件上传中止器：切换或断开中继时立即中止挂起上传，防止 Blob 与清单发往不同中继（I-2） */
  const outboundRelayAbortersRef = useRef<
    Map<string, { client: RelayClient; abortCtrl: AbortController; markRelaySwitched: () => void }>
  >(new Map());
  /** 提前到达的 delivered 回执暂存（msgId -> ts），用于单调合并单清单附件等仍在 sending 的消息状态（M-1） */
  const earlyDeliveredReceiptsRef = useRef<Map<string, number>>(new Map());
  /** M-1a & I-6: 附件发送全周期（从发 manifest 起至全部已排队子包送达）的子包 msgId -> 父消息映射（可加密持久化跨锁屏/重连恢复），杜绝 manifest delivered 提前置 sent 或晚到 chunk 回执丢失 */
  const pendingAttachmentDeliveryRef = useRef<Map<string, PendingAttachmentDeliveryRecord>>(new Map());
  const attachmentPacketToParentRef = useRef<Map<string, string>>(new Map());
  const pendingAttachmentPersistSeqRef = useRef<number>(0);
  const pendingAttachmentPersistCommittedSeqRef = useRef<number>(0);
  const pendingAttachmentPersistRunningRef = useRef<Promise<void> | null>(null);
  const pendingAttachmentPersistRetryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingAttachmentPersistRetryCountRef = useRef<number>(0);
  const pendingAttachmentDeferredQueuedRef = useRef<
    Map<
      string,
      {
        targetKey: string;
        msgRecordId: number;
        startEpoch: number;
        wsEpoch: string;
        writeToken: number | null;
        desiredStatus: "queued" | "sent" | "failed";
        requiresTrackerPersisted?: boolean;
      }
    >
  >(new Map());
  const pendingAttachmentDeferredFlushingRef = useRef<Set<string>>(new Set());
  const pendingAttachmentDeferredRetryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingAttachmentDeferredRetryCountRef = useRef<number>(0);
  const pendingAttachmentFallbackWriteChainRef = useRef<Map<string, Promise<void>>>(new Map());
  /** Round-12 Important 2: 持久化待完成物理删除的已校验附件槽位集合（锁屏中断清理或单次删盘失败后于原档案下次解锁自动补删） */
  const pendingAttachmentDeletionsRef = useRef<Set<string>>(new Set());
  const pendingAttachmentDeletionsChainRef = useRef<Promise<void>>(Promise.resolve());
  const pendingAttachmentDeletionsRetryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingAttachmentDeletionsRetryCountRef = useRef<number>(0);
  const flushDeferredQueuedAttachmentStatusesRef = useRef<(() => void) | null>(null);

  const persistPendingAttachmentDeletions = useCallback(
    (opts: { startEpoch: number; wsEpoch: string; writeToken: number | null }): Promise<boolean> => {
      const isValid = () =>
        unlockedRef.current &&
        pqSession.isPqUnlocked() &&
        pqMetaRef.current !== null &&
        sessionEpochRef.current === opts.startEpoch &&
        activeWriteTokenRef.current === opts.writeToken;
      if (!isValid()) return Promise.resolve(false);
      let ok = false;
      const next = pendingAttachmentDeletionsChainRef.current
        .catch(() => {})
        .then(async () => {
          if (!isValid()) return;
          const items = [...pendingAttachmentDeletionsRef.current]
            .filter((sid) => /^[0-9a-f]{16,64}$/i.test(sid))
            .slice(-MAX_PENDING_ATTACHMENT_DELETIONS);
          try {
            const enc = await pqSession.encryptLocalStringWithSession(
              null,
              JSON.stringify(items),
              "pending-att-deletions",
            );
            if (!isValid()) return;
            await withSameSessionEpochRetry(opts.startEpoch, opts.writeToken, opts.wsEpoch, (ep) =>
              tauri.settingsSet(PENDING_ATTACHMENT_DELETIONS_SETTING, enc, ep, opts.writeToken ?? undefined),
            );
            if (!isValid()) return;
            ok = true;
          } catch {
            ok = false;
          }
        });
      pendingAttachmentDeletionsChainRef.current = next;
      return next.then(() => ok);
    },
    [withSameSessionEpochRetry],
  );

  const schedulePendingAttachmentDeletionsRetry = useCallback(
    (opts: { startEpoch: number; wsEpoch: string; writeToken: number | null }) => {
      if (pendingAttachmentDeletionsRef.current.size === 0) return;
      if (pendingAttachmentDeletionsRetryTimerRef.current) return;
      const isValid = () =>
        unlockedRef.current &&
        sessionEpochRef.current === opts.startEpoch &&
        activeWriteTokenRef.current === opts.writeToken;
      if (!isValid()) return;
      const backoffs = [300, 1000, 3000, 5000] as const;
      const delay = backoffs[Math.min(pendingAttachmentDeletionsRetryCountRef.current, backoffs.length - 1)];
      pendingAttachmentDeletionsRetryCountRef.current += 1;
      pendingAttachmentDeletionsRetryTimerRef.current = setTimeout(() => {
        pendingAttachmentDeletionsRetryTimerRef.current = null;
        if (!isValid() || pendingAttachmentDeletionsRef.current.size === 0) return;
        void (async () => {
          const referencedNow = new Set<string>();
          for (const list of Object.values(messagesRef.current)) {
            for (const m of list) {
              const att = parseAttachmentMessage(m.body);
              if (att) {
                referencedNow.add(att.storageId ?? att.fileId);
                referencedNow.add(att.fileId);
              }
            }
          }
          let changed = false;
          let hadErr = false;
          const curEp = resolveSameSessionWsEpoch(opts.startEpoch, opts.writeToken, opts.wsEpoch) || undefined;
          for (const sid of [...pendingAttachmentDeletionsRef.current]) {
            if (!isValid()) return;
            if (referencedNow.has(sid)) {
              pendingAttachmentDeletionsRef.current.delete(sid);
              changed = true;
              continue;
            }
            try {
              await tauri.attachmentDelete(sid, curEp, opts.writeToken ?? undefined);
              if (!isValid()) return;
              await tauri.fileTransferDelete(sid, curEp, opts.writeToken ?? undefined).catch(() => {});
              if (!isValid()) return;
              pendingAttachmentDeletionsRef.current.delete(sid);
              changed = true;
            } catch {
              hadErr = true;
            }
          }
          if (!isValid()) return;
          if (changed) {
            pendingAttachmentDeletionsRetryCountRef.current = 0;
            void persistPendingAttachmentDeletions(opts);
          }
          if (hadErr && pendingAttachmentDeletionsRef.current.size > 0) {
            schedulePendingAttachmentDeletionsRetry(opts);
          }
        })();
      }, delay);
    },
    [persistPendingAttachmentDeletions, resolveSameSessionWsEpoch],
  );
  const persistPendingAttachmentDeliveries = useCallback(
    (opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null }): Promise<boolean> => {
      const startEpoch = opts?.startEpoch ?? sessionEpochRef.current;
      const writeToken = opts?.writeToken !== undefined ? opts.writeToken : activeWriteTokenRef.current;
      const fallbackWsEpoch = opts?.wsEpoch ?? workspaceEpochRef.current;
      const isPersistSessionValid = () =>
        unlockedRef.current &&
        pqSession.isPqUnlocked() &&
        pqMetaRef.current !== null &&
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken;
      if (!isPersistSessionValid()) {
        return Promise.resolve(false);
      }
      const targetSeq = ++pendingAttachmentPersistSeqRef.current;
      const scheduleRetry = () => {
        if (!isPersistSessionValid()) return;
        if (pendingAttachmentPersistCommittedSeqRef.current >= pendingAttachmentPersistSeqRef.current) return;
        if (pendingAttachmentPersistRetryTimerRef.current) return;
        const backoffs = [200, 500, 1500, 5000] as const;
        const delay = backoffs[Math.min(pendingAttachmentPersistRetryCountRef.current, backoffs.length - 1)];
        pendingAttachmentPersistRetryCountRef.current += 1;
        pendingAttachmentPersistRetryTimerRef.current = setTimeout(() => {
          pendingAttachmentPersistRetryTimerRef.current = null;
          if (!isPersistSessionValid()) return;
          if (pendingAttachmentPersistCommittedSeqRef.current < pendingAttachmentPersistSeqRef.current) {
            void persistPendingAttachmentDeliveries({ startEpoch, wsEpoch: fallbackWsEpoch, writeToken });
          }
        }, delay);
      };
      // I-6: 串行冲刷循环保证任意调用方（如快照 A）在被更新快照 B 覆盖时，必须等待包含 A+B 全部变更的最新快照确实提交至 SQLite 后才返回 true；
      // 若落盘失败则不推进 committedSeq，并自动挂载后台指数退避重试直至提交成功
      const runFlushLoop = async (): Promise<void> => {
        while (pendingAttachmentPersistCommittedSeqRef.current < pendingAttachmentPersistSeqRef.current) {
          if (!isPersistSessionValid()) return;
          const snapshotSeq = pendingAttachmentPersistSeqRef.current;
          const protectedDeferredSids = new Set<string>(pendingAttachmentDeferredQueuedRef.current.keys());
          const { json: serialized, includedSids } = serializePendingAttachmentDeliveries(
            pendingAttachmentDeliveryRef.current,
            protectedDeferredSids,
          );
          // Round-7 Important B: 仅记录实际入选 serialized 的记录版本，避免被容量截断或 TTL 过滤的项被误记为已落盘
          const snapshotVersions = new Map<string, number>();
          for (const sidKey of includedSids) {
            const recItem = pendingAttachmentDeliveryRef.current.get(sidKey);
            if (recItem) {
              snapshotVersions.set(sidKey, recItem.receiptVersion);
            }
          }
          let wrote = false;
          for (let attempt = 0; attempt < 2 && !wrote; attempt += 1) {
            try {
              const enc = await pqSession.encryptLocalStringWithSession(
                null,
                serialized,
                "pending-att-delivery",
              );
              if (!isPersistSessionValid()) return;
              // 若加密期间已有更新快照进入，跳过本次旧快照写入并立刻进入下一轮加密写入最新快照（调用方仍持续等待直至新快照真正落盘）
              if (pendingAttachmentPersistSeqRef.current !== snapshotSeq) {
                wrote = true;
                break;
              }
              await withSameSessionEpochRetry(startEpoch, writeToken, fallbackWsEpoch, (ep) =>
                tauri.settingsSet(PENDING_ATTACHMENT_DELIVERIES_SETTING, enc, ep, writeToken ?? undefined),
              );
              if (!isPersistSessionValid()) return;
              for (const [sidKey, snapVer] of snapshotVersions.entries()) {
                const liveItem = pendingAttachmentDeliveryRef.current.get(sidKey);
                if (liveItem) {
                  liveItem.baseTrackerPersisted = true;
                  liveItem.persistedReceiptVersion = Math.max(liveItem.persistedReceiptVersion, snapVer);
                }
              }
              pendingAttachmentPersistCommittedSeqRef.current = Math.max(
                pendingAttachmentPersistCommittedSeqRef.current,
                snapshotSeq,
              );
              pendingAttachmentPersistRetryCountRef.current = 0;
              if (pendingAttachmentPersistRetryTimerRef.current) {
                clearTimeout(pendingAttachmentPersistRetryTimerRef.current);
                pendingAttachmentPersistRetryTimerRef.current = null;
              }
              wrote = true;
              flushDeferredQueuedAttachmentStatusesRef.current?.();
            } catch {
              if (!isPersistSessionValid()) return;
              if (attempt === 0) {
                await new Promise((r) => setTimeout(r, 25));
              }
            }
          }
          if (!wrote) {
            scheduleRetry();
            return;
          }
        }
        if (pendingAttachmentPersistCommittedSeqRef.current >= pendingAttachmentPersistSeqRef.current) {
          flushDeferredQueuedAttachmentStatusesRef.current?.();
        }
      };

      const startLoopIfIdle = (): Promise<void> => {
        if (!pendingAttachmentPersistRunningRef.current) {
          const p = runFlushLoop().finally(() => {
            if (pendingAttachmentPersistRunningRef.current === p) {
              pendingAttachmentPersistRunningRef.current = null;
            }
          });
          pendingAttachmentPersistRunningRef.current = p;
        }
        return pendingAttachmentPersistRunningRef.current;
      };

      return (async (): Promise<boolean> => {
        while (
          pendingAttachmentPersistCommittedSeqRef.current <
          Math.max(targetSeq, pendingAttachmentPersistSeqRef.current)
        ) {
          if (!isPersistSessionValid()) return false;
          const prevCommitted = pendingAttachmentPersistCommittedSeqRef.current;
          await startLoopIfIdle();
          const requiredSeq = Math.max(targetSeq, pendingAttachmentPersistSeqRef.current);
          if (pendingAttachmentPersistCommittedSeqRef.current >= requiredSeq) {
            return true;
          }
          if (pendingAttachmentPersistCommittedSeqRef.current <= prevCommitted) {
            // 最新快照（含并发到达的快照 B）落盘失败未推进已提交序号：挂好后台重试并返回 false，绝不谎报成功
            scheduleRetry();
            return false;
          }
        }
        return true;
      })();
    },
    [withSameSessionEpochRetry],
  );
  const clearPendingAttachmentDelivery = useCallback(
    (
      storageId?: string,
      opts?: {
        persist?: boolean;
        onlyOtherRelayUrl?: string | null;
        onlySending?: boolean;
        startEpoch?: number;
        wsEpoch?: string;
        writeToken?: number | null;
      },
    ): Promise<boolean> => {
      let changed = false;
      if (storageId !== undefined) {
        pendingAttachmentDeferredQueuedRef.current.delete(storageId);
        const rec = pendingAttachmentDeliveryRef.current.get(storageId);
        if (rec) {
          for (const pid of rec.trackedPacketMsgIds) {
            if (attachmentPacketToParentRef.current.get(pid) === storageId) {
              attachmentPacketToParentRef.current.delete(pid);
            }
          }
          pendingAttachmentDeliveryRef.current.delete(storageId);
          changed = true;
        }
      } else if (opts?.onlySending) {
        for (const [sid, rec] of [...pendingAttachmentDeliveryRef.current.entries()]) {
          if (rec.sending) {
            pendingAttachmentDeferredQueuedRef.current.delete(sid);
            for (const pid of rec.trackedPacketMsgIds) {
              if (attachmentPacketToParentRef.current.get(pid) === sid) {
                attachmentPacketToParentRef.current.delete(pid);
              }
            }
            pendingAttachmentDeliveryRef.current.delete(sid);
            changed = true;
          }
        }
      } else if (opts?.onlyOtherRelayUrl) {
        const keepUrl = opts.onlyOtherRelayUrl;
        for (const [sid, rec] of [...pendingAttachmentDeliveryRef.current.entries()]) {
          // 切线清理时绝不删除已完成等待本地提交 sent 或尚在落定父状态的记录
          if (rec.completedAwaitingSentCommit || rec.finalizing) continue;
          if (rec.sending || (rec.relayUrl && rec.relayUrl !== keepUrl)) {
            pendingAttachmentDeferredQueuedRef.current.delete(sid);
            for (const pid of rec.trackedPacketMsgIds) {
              if (attachmentPacketToParentRef.current.get(pid) === sid) {
                attachmentPacketToParentRef.current.delete(pid);
              }
            }
            pendingAttachmentDeliveryRef.current.delete(sid);
            changed = true;
          }
        }
      } else {
        changed = pendingAttachmentDeliveryRef.current.size > 0;
        pendingAttachmentDeferredQueuedRef.current.clear();
        pendingAttachmentDeliveryRef.current.clear();
        attachmentPacketToParentRef.current.clear();
      }
      if (changed && opts?.persist) {
        return persistPendingAttachmentDeliveries({
          startEpoch: opts.startEpoch,
          wsEpoch: opts.wsEpoch,
          writeToken: opts.writeToken,
        });
      }
      return Promise.resolve(true);
    },
    [persistPendingAttachmentDeliveries],
  );
  /** 联系人密钥束最新核验缓存（fpr -> { client, connGen, at, ok }），用于发送前刷新宽限期外已滚动的联系人密钥束（I-1 / I-1a） */
  const contactBundleRefreshedAtRef = useRef<
    Map<string, { client: RelayClient; connGen: number; at: number; ok: boolean }>
  >(new Map());
  /** 联系人密钥束最近一次经密码学验证确认有效的时间戳（用于结合最小 WFS 宽限期 24h 判断是否可能已过期，I-1a） */
  const contactBundleLastConfirmedAtRef = useRef<Map<string, number>>(new Map());
  const inFlightPreSendBundleRefreshRef = useRef<Map<string, Promise<void>>>(new Map());
  const startIncomingBlobBypassDownloadRef = useRef<
    ((
      entry: IncomingFileEntry,
      opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null; resumeKey?: string; attempt?: number },
    ) => Promise<boolean>) | null
  >(null);
  const enqueueIncomingBlobBypassDownloadRef = useRef<
    ((
      entry: IncomingFileEntry,
      opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null; resumeKey?: string; attempt?: number },
    ) => void) | null
  >(null);
  const incomingOutOfOrderRef = useRef<
    Map<
      string,
      {
        contactId: number | null;
        groupId: string | null;
        senderFpr: string;
        chunks: Map<string, { storageId: string; chunk: FileChunkPayload }>;
      }
    >
  >(new Map());
  const incomingOutOfOrderBytesRef = useRef<number>(0);
  const pendingAddsRef = useRef<Map<string, Promise<Contact>>>(new Map());
  /** 绑定当前会话与连接代次的待补钥/待同步群中继入站消息缓冲（锁屏/断连即清，有界去重） */
  const pendingRelayMessagesRef = useRef<PendingRelayIncomingMessage[]>([]);
  const inFlightKeyLookupsRef = useRef<Set<string>>(new Set());
  const pendingRelayDrainChainRef = useRef<Promise<void>>(Promise.resolve());
  const deviceIdRef = useRef<string>("");
  const deviceNameRef = useRef<string>("");
  const relayDeviceSyncEnabledRef = useRef<boolean>(false);
  const relayDeviceCountRef = useRef<number>(0);
  const relayStatusRef = useRef<RelayStatus>("disconnected");
  relayStatusRef.current = relayStatus;
  const currentViewRef = useRef<View>(null);
  currentViewRef.current = view;
  const pushWebhookUrlRef = useRef<string>("");
  const pushWebhookKindRef = useRef<PushWebhookKind>("bark");
  const pushWebhookSyncedRelayUrlRef = useRef<string>("");
  const serverPushEnabledRef = useRef<boolean>(false);
  const readReceiptWatermarksRef = useRef<ReceiptWatermarkMap>({});
  const sentReadReceiptMsgIdsRef = useRef<Set<string>>(new Set());
  const pendingReadReceiptsRef = useRef<Map<number, Set<string>>>(new Map());
  const readReceiptTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const settingsRef = useRef<AppSettings>(DEFAULT_SETTINGS);
  settingsRef.current = settings;
  const pendingSyncOutMirrorsRef = useRef<
    Map<
      string,
      { targetType: "dm" | "group"; peerFpr?: string; groupId?: string; msgId: string; text: string; createdAt: number }
    >
  >(new Map());
  const pendingSyncMessagesRef = useRef<
    Array<{
      fromDeviceId: string;
      outerMsgId: string;
      blocks: string[];
      queueId?: number;
      client: RelayClient;
      connGen: number;
      startEpoch: number;
      writeToken: number | null;
      peerFpr?: string;
      groupId?: string;
      attempts: number;
    }>
  >([]);
  const pendingSyncDrainChainRef = useRef<Promise<void>>(Promise.resolve());
  const incomingSyncImagesRef = useRef<
    Map<
      string,
      {
        originDeviceId: string;
        fileId: string;
        localStorageId: string;
        fileKey: Uint8Array;
        meta: SyncOutAttachmentPayload["attachment"];
        receivedChunks: Set<number>;
        contactId: number | null;
        groupId: string | null;
        peerFpr: string | null;
      }
    >
  >(new Map());
  const pendingSyncImgChunksRef = useRef<
    Map<string, Array<{ payload: SyncImgChunkPayload; queueId?: number; client: RelayClient; connGen: number; startEpoch: number; writeToken: number | null }>>
  >(new Map());
  const pendingSyncImgBytesRef = useRef<number>(0);
  /** P1-02: 历史曾绑定过 pigeon-room 的私聊对端指纹与群组 ID（移除端点后永久保留；单独追踪已落盘集合防止未持久化早退） */
  const roomBoundDmFprsRef = useRef<Set<string>>(new Set());
  const persistedRoomBoundDmFprsRef = useRef<Set<string>>(new Set());
  const roomBoundGroupIdsRef = useRef<Set<string>>(new Set());
  const persistedRoomBoundGroupIdsRef = useRef<Set<string>>(new Set());
  /** P1-03: 仅由历史导入创建、尚未收到私人中继实时 group_state 核验成员名单的群组 */
  const unverifiedImportedGroupIdsRef = useRef<Set<string>>(new Set());
  /** P1-06 & R5-P1-01: 按联系人指纹持久化的单调事件修订时钟与删除墓碑（串行落盘）+ 变更版本号 */
  const contactSyncClockRef = useRef<Map<string, ContactSyncClockEntry>>(new Map());
  const contactClockVersionRef = useRef<number>(0);
  const contactClockWriteChainRef = useRef<Promise<void>>(Promise.resolve());
  /** R5-P2-01: 多端同步图片清单落盘单调序号，与 contactDeleteGuarded 协同消除删除期间并发清单漏记墓碑竞态 */
  const syncImgManifestSeqRef = useRef<number>(0);
  /** P1-09: 按规范化指纹串行化联系人读-改-写，首 await 前同步占位 */
  const contactFprLocksRef = useRef<Map<string, Promise<void>>>(new Map());
  /** P1-14: 按 (originDeviceId:fileId) 串行化同步图片清单与分片恢复/落盘，防止重复清单覆盖进度 */
  const syncImageLocksRef = useRef<Map<string, Promise<void>>>(new Map());
  /** P1-05: 去重同一连接的旧密钥束恢复指引提示 */
  const staleBundleNotifiedRef = useRef<string | null>(null);
  /** P1-16: 按外层 msgId 追踪所有在途历史同步 sync_send，绑定会话/角色/帧类型/目标/连接代次 */
  const pendingHistorySyncSendsRef = useRef<
    Map<
      string,
      {
        sessionId: string;
        role: "responder" | "requester";
        frameKind: HistorySyncPayload["kind"];
        targetDeviceId: string;
        client: RelayClient;
        connGen: number;
        resolve: (res: { delivered: number; queued: number }) => void;
        reject: (err: Error) => void;
        timer: ReturnType<typeof setTimeout>;
      }
    >
  >(new Map());
  /** P1-16: 在派发 pigeon-history-done 前即绑定预期批次数、会话/连接与双向独立确认状态，消除乱序竞态 */
  const awaitingDoneAckResponderRef = useRef<{
    sessionId: string;
    requesterDeviceId: string;
    expectedTotalBatches: number;
    relayDoneAccepted: boolean;
    receiverDoneConfirmed: boolean;
    client: RelayClient;
    connGen: number;
    timer: ReturnType<typeof setTimeout> | null;
  } | null>(null);
  const incomingHistoryRuntimeRef = useRef<{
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
    client: RelayClient;
    connGen: number;
    startEpoch: number;
    writeToken: number | null;
  } | null>(null);
  const outgoingHistoryRuntimeRef = useRef<{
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
    importedMessages: number;
    skippedMessages: number;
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
    client: RelayClient;
    connGen: number;
    startEpoch: number;
    writeToken: number | null;
  } | null>(null);
  const handleSelfSyncMessageRef = useRef<
    | ((
        fromDeviceId: string,
        outerMsgId: string,
        blocks: string[],
        queueId?: number,
        binding?: {
          client?: RelayClient | null;
          connGen?: number;
          startEpoch?: number;
          writeToken?: number | null;
          attempt?: number;
        },
      ) => Promise<void>)
    | null
  >(null);
  const handleNetworkMessageRef = useRef<
    | ((
        from: string,
        groupId: string | null,
        outerMsgId: string,
        blocks: string[],
        queueId?: number,
        binding?: {
          client?: RelayClient | null;
          connGen?: number;
          startEpoch?: number;
          writeToken?: number | null;
          attempt?: number;
          queuedAt?: number;
        },
      ) => Promise<void>)
    | null
  >(null);
  const [readWatermarks, setReadWatermarks] = useState<ReadWatermarkMap>({});
  const [readWatermarksReady, setReadWatermarksReady] = useState<boolean>(false);
  const readWatermarksRef = useRef<ReadWatermarkMap>({});
  const readWatermarksReadyRef = useRef<boolean>(false);
  const readWatermarkWriteChainRef = useRef<Promise<void>>(Promise.resolve());
  const readWatermarkPendingPersistRef = useRef<boolean>(false);
  /** 记录本会话通过 pigeon-history-batch 导入的历史消息 ID，避免被误计为离线未读突发 */
  const historySyncedMsgIdsRef = useRef<Set<number>>(new Set());
  const [myCerts, setMyCerts] = useState<Cert[]>([]);
  const [myRevocations, setMyRevocations] = useState<Revocation[]>([]);
  const myCertsRef = useRef<Cert[]>([]);
  const myRevocationsRef = useRef<Revocation[]>([]);
  myCertsRef.current = myCerts;
  myRevocationsRef.current = myRevocations;

  const identityRef = useRef<Identity | null>(null);
  const contactsRef = useRef<Contact[]>([]);
  const groupsRef = useRef<Group[]>([]);
  const messagesRef = useRef<Record<string, Message[]>>({});
  const relayUrlRef = useRef("");
  const relaySecretRef = useRef("");
  const roomEndpointsRef = useRef<RoomEndpoint[]>([]);
  const roomRuntimesRef = useRef<Record<string, RoomEndpointRuntime>>({});
  identityRef.current = identity;
  contactsRef.current = contacts;
  groupsRef.current = groups;
  messagesRef.current = messages;
  relayUrlRef.current = relayUrl;
  relaySecretRef.current = relaySecret;
  roomEndpointsRef.current = roomEndpoints;
  roomRuntimesRef.current = roomRuntimes;

  /** 串行化全部身份/口令/抹除/轮换操作，彻底消除并发交错竞态（P0-02, P0-03） */
  const withIdentityLock = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const run = identityMutexRef.current.then(fn, fn);
    identityMutexRef.current = run.catch(() => {});
    return run;
  }, []);

  /** 串行化全部房间端点配置/审批状态提交，消除并发写覆盖与修订号竞态 */
  const withEndpointWriteLock = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const run = endpointWriteChainRef.current.then(fn, fn);
    endpointWriteChainRef.current = run.catch(() => {});
    return run;
  }, []);

  /** P1-09: 按规范化指纹串行化联系人读-改-写（首 await 前同步入队，避免 pendingAdds 竞态） */
  const withContactFprLock = useCallback(<T,>(fpr: string, fn: () => Promise<T>): Promise<T> => {
    const key = normalizeFpr(fpr);
    if (!key) return fn();
    const prev = contactFprLocksRef.current.get(key) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.then(
      () => {
        if (contactFprLocksRef.current.get(key) === tail) {
          contactFprLocksRef.current.delete(key);
        }
      },
      () => {
        if (contactFprLocksRef.current.get(key) === tail) {
          contactFprLocksRef.current.delete(key);
        }
      },
    );
    contactFprLocksRef.current.set(key, tail);
    return run;
  }, []);

  /** P1-06: 串行化全部联系人同步时钟与墓碑写入，防止跨指纹并发覆盖 */
  const withContactClockWriteLock = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const run = contactClockWriteChainRef.current.then(fn, fn);
    contactClockWriteChainRef.current = run.then(
      () => {},
      () => {},
    );
    return run;
  }, []);

  /** R5-P1-01: 统一更新联系人同步时钟并单调递增版本号，供 buildHistorySnapshot 验证快照一致性 */
  const setContactSyncClockMap = useCallback((nextMap: Map<string, ContactSyncClockEntry>) => {
    contactSyncClockRef.current = nextMap;
    contactClockVersionRef.current += 1;
  }, []);

  /** P1-14: 按 (originDeviceId:fileId) 串行化多端同步图片清单与分片状态读写 */
  const withSyncImageLock = useCallback(<T,>(imgKey: string, fn: () => Promise<T>): Promise<T> => {
    const prev = syncImageLocksRef.current.get(imgKey) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.then(
      () => {
        if (syncImageLocksRef.current.get(imgKey) === tail) {
          syncImageLocksRef.current.delete(imgKey);
        }
      },
      () => {
        if (syncImageLocksRef.current.get(imgKey) === tail) {
          syncImageLocksRef.current.delete(imgKey);
        }
      },
    );
    syncImageLocksRef.current.set(imgKey, tail);
    return run;
  }, []);

  const clearAwaitingDoneAckResponder = useCallback((expected?: unknown) => {
    const cur = awaitingDoneAckResponderRef.current;
    if (!cur) return;
    if (expected !== undefined && cur !== expected) return;
    if (cur.timer) {
      clearTimeout(cur.timer);
      cur.timer = null;
    }
    awaitingDoneAckResponderRef.current = null;
  }, []);

  const isWriteGuardActive = useCallback((guard: SessionWriteGuard): boolean => {
    if (guard.assertActive) {
      try {
        guard.assertActive();
        return true;
      } catch {
        return false;
      }
    }
    return (
      sessionEpochRef.current === guard.startEpoch &&
      activeWriteTokenRef.current === guard.writeToken &&
      unlockedRef.current &&
      Boolean(identityRef.current) &&
      pgp.isUnlocked()
    );
  }, []);

  const commitSettingsEntriesAtomic = useCallback(
    async (
      entries: Array<{ key: string; value: string }>,
      isAlive: () => boolean,
    ): Promise<boolean> => {
      if (!isAlive()) return false;
      const wsEpoch = workspaceEpochRef.current;
      if (wsEpoch) {
        await tauri.settingsBatchSetGuarded(entries, wsEpoch, false);
      } else if (entries.length === 1) {
        await tauri.settingsSet(entries[0].key, entries[0].value);
      } else {
        throw new Error("工作区代次未就绪，已拒绝非原子多键写入");
      }
      return isAlive();
    },
    [],
  );

  /** 跨标签页广播身份变更、锁定与清理事件（按 activeProfileId 隔离，P0-08） */
  const broadcastWorkspaceEvent = useCallback((kind: "wipe" | "lock" | "identity-changed", epoch = "") => {
    const payload = {
      kind,
      epoch,
      profileId: activeProfileIdRef.current,
      sender: instanceIdRef.current,
      at: Date.now(),
    };
    try {
      if (typeof BroadcastChannel !== "undefined") {
        const ch = new BroadcastChannel(WORKSPACE_SYNC_CHANNEL);
        ch.postMessage(payload);
        ch.close();
      }
    } catch {
      // 忽略无 BroadcastChannel 环境
    }
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(scopedProfileLsKey(WORKSPACE_SYNC_LS_KEY, activeProfileIdRef.current), JSON.stringify(payload));
      }
    } catch {
      // 忽略无 localStorage 环境
    }
  }, []);

  const toast = useCallback((text: string, kind: Toast["kind"] = "info") => {
    const id = ++toastSeq.current;
    setToasts((t) => [...t, { id, text, kind }]);
    const timer = setTimeout(() => {
      toastTimersRef.current.delete(timer);
      setToasts((t) => t.filter((x) => x.id !== id));
    }, 3600);
    toastTimersRef.current.add(timer);
  }, []);

  const clearToasts = useCallback(() => {
    for (const timer of toastTimersRef.current) clearTimeout(timer);
    toastTimersRef.current.clear();
    setToasts([]);
  }, []);

  const clearPendingAcks = useCallback(() => {
    for (const p of sentAcksRef.current.values()) {
      clearTimeout(p.timer);
    }
    sentAcksRef.current.clear();
    for (const w of packetAckWaitersRef.current.values()) {
      clearTimeout(w.timer);
      w.reject(new Error("连接已断开或锁定"));
    }
    packetAckWaitersRef.current.clear();
  }, []);

  const clearStartupTimers = useCallback(() => {
    for (const t of startupTimersRef.current) clearTimeout(t);
    startupTimersRef.current = [];
  }, []);

  /** 仅读取身份是否存在与门禁状态，绝不在锁屏前读取姓名/邮箱/指纹/私钥（P1-01） */
  const fetchGateStatus = useCallback(async (): Promise<IdentityGateStatus> => {
    try {
      const st = await tauri.identityGateStatus();
      if (st && typeof st.exists === "boolean") {
        return {
          exists: st.exists,
          hasPassphrase: Boolean(st.hasPassphrase),
          workspaceEpoch: st.workspaceEpoch ?? "",
        };
      }
    } catch (err) {
      // 仅兼容精简 Vitest 测试替身未实现 identity_gate_status 的情况；真实 Tauri / IndexedDB 必须向上抛错（P0-04）
      const msg = err instanceof Error ? err.message : String(err);
      const isMockUnsupported =
        !/__TAURI_INTERNALS__/.test("") &&
        typeof window !== "undefined" &&
        !("__TAURI_INTERNALS__" in window) &&
        typeof indexedDB === "undefined" &&
        /unknown|unsupported|未实现|未知/i.test(msg);
      if (!isMockUnsupported) throw err;
    }
    const id = await tauri.identityGet();
    return {
      exists: !!id,
      hasPassphrase: !!id?.hasPassphrase,
      workspaceEpoch: (await tauri.settingsGet("workspace_epoch_v1").catch(() => null)) ?? "",
    };
  }, []);

  const isLocalCryptoReady = useCallback(() => pqSession.isPqUnlocked() && pqMetaRef.current !== null, []);

  const decryptMessageRow = useCallback(
    async (m: Message, pqHandle: pqSession.LocalPqHandle | null = null): Promise<Message> => {
      try {
        const body = await pqSession.decryptLocalStringWithSession(pqHandle, m.body, "msg", {
          allowLegacyPlaintext: true,
        });
        return { ...m, body };
      } catch {
        return m;
      }
    },
    [],
  );

  const decryptMessageRows = useCallback(
    async (rows: Message[], pqHandle: pqSession.LocalPqHandle | null = null): Promise<Message[]> => {
      if (rows.length === 0) return [];
      const encIndices: number[] = [];
      const encItems: pqSession.LocalDecryptBatchItem[] = [];
      for (let i = 0; i < rows.length; i++) {
        if (isLocalEncryptedString(rows[i].body)) {
          encIndices.push(i);
          encItems.push({ stored: rows[i].body, aadScope: "msg", allowLegacyPlaintext: true });
        }
      }
      if (encItems.length === 0) return rows;
      try {
        const decrypted = await pqSession.decryptLocalStringsBatchWithSession(pqHandle, encItems);
        const out = [...rows];
        for (let i = 0; i < encIndices.length; i++) {
          const idx = encIndices[i];
          out[idx] = { ...rows[idx], body: decrypted[i] };
        }
        return out;
      } catch {
        // 单行密文损坏时降级逐行解密，保持未损坏消息可读
        const out: Message[] = [];
        for (const r of rows) {
          out.push(await decryptMessageRow(r, pqHandle));
        }
        return out;
      }
    },
    [decryptMessageRow],
  );

  const encryptMessageBody = useCallback(
    async (body: string, pqHandle: pqSession.LocalPqHandle | null = null): Promise<string> => {
      return pqSession.encryptLocalStringWithSession(pqHandle, body, "msg");
    },
    [],
  );

  const persistSessionTokens = useCallback(
    async (
      pqHandle: pqSession.LocalPqHandle | null,
      guard: SessionWriteGuard,
    ): Promise<boolean> => {
      if ((!pqHandle && !pqSession.isPqUnlocked()) || !isWriteGuardActive(guard)) return false;
      try {
        const obj = Object.fromEntries(sessionTokensRef.current.entries());
        const enc = await pqSession.encryptLocalStringWithSession(pqHandle, JSON.stringify(obj), "tokens");
        if (!isWriteGuardActive(guard)) return false;
        return await commitSettingsEntriesAtomic([{ key: ENCRYPTED_TOKENS_KEY, value: enc }], () =>
          isWriteGuardActive(guard),
        );
      } catch {
        return false;
      }
    },
    [commitSettingsEntriesAtomic, isWriteGuardActive],
  );

  const hydrateSessionTokens = useCallback(
    async (pqHandle: pqSession.LocalPqHandle | null, assertNotCancelled?: () => void) => {
      assertNotCancelled?.();
      sessionTokensRef.current.clear();
      let migrated = false;
      const legacyKeysToRemove: string[] = [];
      try {
        const raw = await tauri.settingsGet(ENCRYPTED_TOKENS_KEY);
        assertNotCancelled?.();
        if (raw) {
          const plain = await pqSession.decryptLocalStringWithSession(pqHandle, raw, "tokens", {
            allowLegacyPlaintext: true,
          });
          assertNotCancelled?.();
          const obj = JSON.parse(plain) as Record<string, string>;
          for (const [k, v] of Object.entries(obj)) {
            if (typeof v === "string" && v) sessionTokensRef.current.set(k, v);
          }
        }
      } catch (err) {
        if (err instanceof UnlockCancelledError) throw err;
        // 忽略损坏令牌缓存，下次将重新挑战认证
      }
      assertNotCancelled?.();
      // P1-02 & P1-05: 仅当当前激活的是默认身份（"default"）时才迁移历史无前缀 localStorage 令牌，
      // 绝不允许非默认身份窃取或删除默认身份遗留在 localStorage 的旧版令牌；先确认加密落盘再清除明文键
      if (activeProfileIdRef.current === DEFAULT_PROFILE_ID) {
        try {
          if (typeof localStorage !== "undefined") {
            for (let i = 0; i < localStorage.length; i++) {
              const k = localStorage.key(i);
              if (k && (k.startsWith(RELAY_TOKEN_PREFIX) || k.startsWith(ROOM_TOKEN_PREFIX))) {
                const v = localStorage.getItem(k);
                if (v && !sessionTokensRef.current.has(k)) {
                  sessionTokensRef.current.set(k, v);
                  migrated = true;
                }
                legacyKeysToRemove.push(k);
              }
            }
          }
        } catch {
          // 忽略
        }
      }
      const canEncrypt = Boolean(pqHandle) || pqSession.isPqUnlocked();
      if (migrated && canEncrypt) {
        assertNotCancelled?.();
        const saved = await persistSessionTokens(pqHandle, {
          startEpoch: sessionEpochRef.current,
          writeToken: activeWriteTokenRef.current,
          assertActive: assertNotCancelled ?? (() => {
            if (!unlockedRef.current || !identityRef.current || !pgp.isUnlocked()) {
              throw new UnlockCancelledError();
            }
          }),
        });
        assertNotCancelled?.();
        if (!saved) return;
      }
      if (legacyKeysToRemove.length > 0 && canEncrypt) {
        assertNotCancelled?.();
        try {
          if (typeof localStorage !== "undefined") {
            for (const k of legacyKeysToRemove) localStorage.removeItem(k);
          }
        } catch {
          // 忽略
        }
      }
    },
    [persistSessionTokens],
  );

  const persistEncryptedAuxSetting = useCallback(
    async (
      settingKey: string,
      aad: string,
      value: unknown,
      guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null },
    ): Promise<boolean> => {
      const startEpoch = guard?.startEpoch ?? sessionEpochRef.current;
      const writeToken = guard ? guard.writeToken : activeWriteTokenRef.current;
      const wsEpoch = guard?.wsEpoch ?? workspaceEpochRef.current;
      const isGuardOk = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      if (!isGuardOk()) return false;
      try {
        const enc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(value), aad);
        if (!isGuardOk()) return false;
        await tauri.settingsSet(settingKey, enc, wsEpoch || undefined, writeToken ?? undefined);
        return true;
      } catch {
        return false;
      }
    },
    [isLocalCryptoReady],
  );

  /** 将单条消息以确定性 (createdAt ASC, id ASC) 顺序同步写入 ref 与 React 状态 */
  const upsertMessageInState = useCallback((key: string, msg: Message) => {
    const nextRefList = upsertSortedMessage(messagesRef.current[key] ?? [], msg);
    messagesRef.current = { ...messagesRef.current, [key]: nextRefList };
    setMessages((m) => ({
      ...m,
      [key]: upsertSortedMessage(m[key] ?? [], msg),
    }));
  }, []);

  /** 串行合并持久化加密已读水位，严格受会话代次、写令牌与工作区代次围栏保护，并兼容同解锁会话内的合法工作区代次轮换 */
  const persistReadWatermarksNow = useCallback(
    (guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null }) => {
      const startEpoch = guard?.startEpoch ?? sessionEpochRef.current;
      const writeToken = guard ? guard.writeToken : activeWriteTokenRef.current;
      const isGuardOk = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      if (!isGuardOk()) return;
      readWatermarkPendingPersistRef.current = true;
      readWatermarkWriteChainRef.current = readWatermarkWriteChainRef.current.then(async () => {
        if (!readWatermarkPendingPersistRef.current || !isGuardOk()) return;
        readWatermarkPendingPersistRef.current = false;
        const snapshot: ReadWatermarkMap = { ...readWatermarksRef.current };
        try {
          const enc = await pqSession.encryptLocalStringWithSession(
            null,
            serializeReadWatermarks(snapshot),
            "read-watermarks",
          );
          if (!isGuardOk()) return;
          const usedWsEpoch = workspaceEpochRef.current || guard?.wsEpoch || "";
          try {
            await tauri.settingsSet(
              READ_WATERMARKS_SETTING,
              enc,
              usedWsEpoch || undefined,
              writeToken ?? undefined,
            );
          } catch (writeErr) {
            const errMsg = writeErr instanceof Error ? writeErr.message : String(writeErr);
            const isEpochMismatch =
              (writeErr instanceof Error && writeErr.name === "WorkspaceEpochMismatchError") ||
              /workspaceEpoch|工作区代次|代次已变|身份状态已在其他会话中发生变更|stale_workspace_epoch/i.test(errMsg);
            if (isEpochMismatch && isGuardOk()) {
              const freshWsEpoch = workspaceEpochRef.current;
              if (freshWsEpoch && freshWsEpoch !== usedWsEpoch) {
                await tauri.settingsSet(
                  READ_WATERMARKS_SETTING,
                  enc,
                  freshWsEpoch,
                  writeToken ?? undefined,
                );
              } else {
                // 保留脏标记以便同会话刚完成工作区代次提交后立即补写
                readWatermarkPendingPersistRef.current = true;
              }
            } else {
              throw writeErr;
            }
          }
        } catch {
          // 锁定、写令牌失效或存储异常时安全放弃，避免跨会话污染
        }
      });
    },
    [isLocalCryptoReady],
  );

  const markConversationRead = useCallback(
    (convKey: string, explicitWatermark?: ReadWatermark) => {
      if (!unlockedRef.current || !isLocalCryptoReady() || !isValidConvKey(convKey)) return;
      const msgKey = convKey.startsWith("chat:")
        ? convKey.slice(5)
        : convKey.startsWith("group:")
          ? convKey.slice(6)
          : null;
      if (!msgKey) return;
      const target = explicitWatermark ?? watermarkForMessages(messagesRef.current[msgKey] ?? []);
      const prev = readWatermarksRef.current[convKey];
      const next = maxWatermark(prev, target);
      if (watermarksEqual(prev, next)) return;
      const updatedMap: ReadWatermarkMap = { ...readWatermarksRef.current, [convKey]: next };
      readWatermarksRef.current = updatedMap;
      setReadWatermarks(updatedMap);
      persistReadWatermarksNow();
    },
    [isLocalCryptoReady, persistReadWatermarksNow],
  );

  const recordBackfilledUnread = useCallback(
    (convKey: string, msgIds: number[]) => {
      if (!unlockedRef.current || !isLocalCryptoReady() || !isValidConvKey(convKey) || msgIds.length === 0) return;
      const prev = readWatermarksRef.current[convKey];
      const next = mergeBackfilledUnreadWatermark(prev, msgIds);
      if (watermarksEqual(prev, next)) return;
      const updatedMap: ReadWatermarkMap = { ...readWatermarksRef.current, [convKey]: next };
      readWatermarksRef.current = updatedMap;
      setReadWatermarks(updatedMap);
      persistReadWatermarksNow();
    },
    [isLocalCryptoReady, persistReadWatermarksNow],
  );

  const isHistorySyncedMessageId = useCallback((msgId: number) => historySyncedMsgIdsRef.current.has(msgId), []);

  const pruneConversationReadWatermark = useCallback(
    (convKey: string) => {
      if (!(convKey in readWatermarksRef.current)) return;
      const { [convKey]: _removed, ...rest } = readWatermarksRef.current;
      readWatermarksRef.current = rest;
      setReadWatermarks(rest);
      persistReadWatermarksNow();
    },
    [persistReadWatermarksNow],
  );

  const recordRoomBoundDmFpr = useCallback(
    async (
      fpr: string | null | undefined,
      guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null },
    ): Promise<boolean> => {
      const norm = normalizeFpr(fpr);
      if (!norm) return true;
      roomBoundDmFprsRef.current.add(norm);
      // P1-02: 仅当内存集合与持久 settings 集合均已包含该指纹时才跳过写盘，避免继承自旧端点的内存条目在解绑后丢失
      if (persistedRoomBoundDmFprsRef.current.has(norm)) return true;
      const snapshot = [...roomBoundDmFprsRef.current];
      const ok = await persistEncryptedAuxSetting(
        ROOM_BOUND_DM_FPRS_SETTING,
        "room-bound-dm-fprs",
        snapshot,
        guard,
      );
      if (ok) {
        for (const item of snapshot) persistedRoomBoundDmFprsRef.current.add(item);
      }
      return ok;
    },
    [persistEncryptedAuxSetting],
  );

  const recordRoomBoundGroupId = useCallback(
    async (
      groupId: string | null | undefined,
      guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null },
    ): Promise<boolean> => {
      const gid = (groupId ?? "").trim().toLowerCase();
      if (!gid) return true;
      roomBoundGroupIdsRef.current.add(gid);
      if (persistedRoomBoundGroupIdsRef.current.has(gid)) return true;
      const snapshot = [...roomBoundGroupIdsRef.current];
      const ok = await persistEncryptedAuxSetting(
        ROOM_BOUND_GROUP_IDS_SETTING,
        "room-bound-group-ids",
        snapshot,
        guard,
      );
      if (ok) {
        for (const item of snapshot) persistedRoomBoundGroupIdsRef.current.add(item);
      }
      return ok;
    },
    [persistEncryptedAuxSetting],
  );

  const isHistoricallyRoomBoundDmFpr = useCallback((peerFpr: string): boolean => {
    const norm = normalizeFpr(peerFpr);
    if (!norm) return false;
    if (roomBoundDmFprsRef.current.has(norm)) return true;
    for (const ep of roomEndpointsRef.current) {
      if (ep.mode !== "dm") continue;
      if (ep.expectedPeerFpr && normalizeFpr(ep.expectedPeerFpr) === norm) return true;
      if (ep.contactId !== null) {
        const c = contactsRef.current.find((x) => x.id === ep.contactId);
        if (c && normalizeFpr(c.fingerprint) === norm) return true;
      }
    }
    return false;
  }, []);

  const isHistoricallyRoomBoundGroupId = useCallback((groupId: string): boolean => {
    const gid = groupId.trim().toLowerCase();
    if (!gid) return false;
    if (roomBoundGroupIdsRef.current.has(gid)) return true;
    return roomEndpointsRef.current.some((e) => e.mode === "group" && e.groupId?.toLowerCase() === gid);
  }, []);

  const syncUnverifiedGroupIdsFromGroups = useCallback((gs: Group[]) => {
    const ids = gs
      .filter((g) => Boolean(g.membershipUnverified))
      .map((g) => g.id.trim().toLowerCase())
      .filter(Boolean);
    unverifiedImportedGroupIdsRef.current = new Set(ids);
    setUnverifiedImportedGroupIds(ids);
  }, []);

  const buildEncryptedContactClockEntry = useCallback(
    async (
      nextMap: Map<string, ContactSyncClockEntry>,
      guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null },
    ): Promise<{ key: string; value: string }> => {
      const startEpoch = guard?.startEpoch ?? sessionEpochRef.current;
      const writeToken = guard ? guard.writeToken : activeWriteTokenRef.current;
      const isGuardOk = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      if (!isGuardOk()) throw new Error("会话已锁定或已变更，已中止联系人同步时钟加密");
      const enc = await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify(Object.fromEntries(nextMap.entries())),
        "contact-sync-clock",
      );
      if (!isGuardOk()) throw new Error("会话已锁定或已变更，已中止联系人同步时钟落盘");
      return { key: CONTACT_SYNC_CLOCK_SETTING, value: enc };
    },
    [isLocalCryptoReady],
  );

  const withSyncImgTombstoneWriteLock = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const run = syncImgTombstoneWriteChainRef.current.then(fn, fn);
    syncImgTombstoneWriteChainRef.current = run.catch(() => {});
    return run;
  }, []);

  /** R6-P2-02: 统一更新同步图片删除墓碑并单调递增版本号，防止跨联系人并发写入互相覆盖 */
  const setPersistedSyncImgTombstonesMap = useCallback((nextMap: Map<string, number>) => {
    persistedSyncImgTombstonesRef.current = nextMap;
    syncImgTombstoneVersionRef.current += 1;
  }, []);

  /** R3-P2-01: 构造加密后的同步图片删除墓碑设置项（8天TTL / 512条上限），供单事务原子提交与独立持久化共用 */
  const buildEncryptedSyncImgTombstonesEntry = useCallback(
    async (
      keys: Iterable<string>,
      guard?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null },
    ): Promise<{
      entry: { key: string; value: string };
      candidate: Map<string, number>;
      normalizedKeys: string[];
    } | null> => {
      const normalizedKeys: string[] = [];
      for (const raw of keys) {
        const k = typeof raw === "string" ? raw.trim() : "";
        if (k && k.length <= 200) normalizedKeys.push(k);
      }
      if (normalizedKeys.length === 0) return null;
      const startEpoch = guard?.startEpoch ?? sessionEpochRef.current;
      const writeToken = guard && guard.writeToken !== undefined ? guard.writeToken : activeWriteTokenRef.current;
      const isGuardOk = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      if (!isGuardOk()) throw new Error("会话已锁定或已变更，已中止同步图片墓碑加密");
      const now = Date.now();
      const candidate = new Map(persistedSyncImgTombstonesRef.current);
      for (const k of normalizedKeys) {
        candidate.set(k, now + SYNC_IMG_TOMBSTONE_TTL_MS);
      }
      pruneSyncImgTombstoneMap(candidate, now);
      const enc = await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify(Object.fromEntries(candidate.entries())),
        "sync-img-tombstones",
      );
      if (!isGuardOk()) throw new Error("会话已锁定或已变更，已中止同步图片墓碑落盘");
      return {
        entry: { key: SYNC_IMG_TOMBSTONES_SETTING, value: enc },
        candidate,
        normalizedKeys,
      };
    },
    [isLocalCryptoReady],
  );

  /** R3-P2-01: 在删除联系人/群聊提交前，完整收集该会话关联的全部同步图片标识（storageId / fileId / originDeviceId:fileId） */
  const collectSyncImageTombstoneKeys = useCallback(
    async (
      msgs: Message[],
      convScope?: { contactId?: number | null; contactFpr?: string | null; groupId?: string | null },
    ): Promise<Set<string>> => {
      const contactFpr =
        normalizeFpr(convScope?.contactFpr) ||
        (convScope?.contactId != null
          ? normalizeFpr(contactsRef.current.find((c) => c.id === convScope.contactId)?.fingerprint)
          : "");
      const keys = new Set<string>();
      for (const m of msgs) {
        const att = parseAttachmentMessage(m.body);
        if (att) {
          const sid = att.storageId ?? att.fileId;
          if (sid) keys.add(sid);
          if (att.fileId) keys.add(att.fileId);
        }
      }
      for (const [imgKey, st] of incomingSyncImagesRef.current.entries()) {
        const matchContact =
          (convScope?.contactId != null && st.contactId === convScope.contactId) ||
          (contactFpr !== "" && st.peerFpr !== null && normalizeFpr(st.peerFpr) === contactFpr && st.groupId === null);
        const matchGroup = convScope?.groupId != null && st.groupId === convScope.groupId;
        if (keys.has(st.localStorageId) || keys.has(st.fileId) || matchContact || matchGroup) {
          keys.add(st.localStorageId);
          keys.add(st.fileId);
          keys.add(imgKey);
        }
      }
      for (const [imgKey, list] of pendingSyncImgChunksRef.current.entries()) {
        const matchPending =
          keys.has(imgKey) ||
          list.some((item) => keys.has(item.payload.storageKey) || keys.has(item.payload.fileId));
        if (matchPending) {
          keys.add(imgKey);
          for (const item of list) {
            keys.add(item.payload.storageKey);
            keys.add(item.payload.fileId);
          }
        }
      }
      if (convScope?.contactId != null || contactFpr !== "" || convScope?.groupId != null) {
        // R5-P2-02: 严禁吞掉 fileTransferList 读取故障——读取失败必须向上抛出以阻断删除/提前 ACK，避免遗漏持久化同步图片墓碑
        const persisted = await tauri.fileTransferList();
        for (const rec of persisted) {
          let syncPeerFpr = "";
          let syncOriginDevId = "";
          if (rec.status === "sync-receiving" && rec.payload && isLocalCryptoReady()) {
            try {
              const plain = await pqSession.decryptLocalStringWithSession(null, rec.payload, "file-transfer", {
                allowLegacyPlaintext: false,
              });
              const parsed = JSON.parse(plain) as { originDeviceId?: string; peerFpr?: string | null };
              if (typeof parsed.peerFpr === "string") syncPeerFpr = normalizeFpr(parsed.peerFpr);
              if (typeof parsed.originDeviceId === "string") syncOriginDevId = parsed.originDeviceId;
            } catch {
              // 无法解密扩展元数据时仍按字段匹配
            }
          }
          const matchContact =
            (convScope?.contactId != null && rec.contactId === convScope.contactId) ||
            (contactFpr !== "" &&
              rec.groupId === null &&
              (normalizeFpr(rec.senderFpr) === contactFpr || syncPeerFpr === contactFpr));
          const matchGroup = convScope?.groupId != null && rec.groupId === convScope.groupId;
          if (matchContact || matchGroup || keys.has(rec.storageId) || (rec.fileId && keys.has(rec.fileId))) {
            if (rec.storageId) keys.add(rec.storageId);
            if (rec.fileId) keys.add(rec.fileId);
            if (syncOriginDevId && rec.fileId) {
              keys.add(`${syncOriginDevId}:${rec.fileId}`);
            }
          }
        }
      }
      return keys;
    },
    [isLocalCryptoReady],
  );

  /** R3-P2-01 & R6-P2-02: 仅在调用方已持有 withSyncImgTombstoneWriteLock 时执行合并加密、落盘与版本递增 */
  const commitSyncImgTombstonesLocked = useCallback(
    async (
      keys: Iterable<string>,
      guard?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null },
    ): Promise<void> => {
      const startEpoch = guard?.startEpoch ?? sessionEpochRef.current;
      const writeToken = guard && guard.writeToken !== undefined ? guard.writeToken : activeWriteTokenRef.current;
      const wsEpoch = guard?.wsEpoch ?? workspaceEpochRef.current;
      const isGuardOk = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      const built = await buildEncryptedSyncImgTombstonesEntry(keys, { startEpoch, wsEpoch, writeToken });
      if (!built) return;
      if (!isGuardOk()) throw new Error("会话已锁定或已变更，已中止同步图片墓碑写入");
      await tauri.settingsSet(
        built.entry.key,
        built.entry.value,
        wsEpoch || undefined,
        writeToken ?? undefined,
      );
      if (!isGuardOk()) throw new Error("会话已锁定或已变更");
      setPersistedSyncImgTombstonesMap(built.candidate);
      for (const k of built.normalizedKeys) {
        tombstonedStorageIdsRef.current.add(k);
      }
    },
    [buildEncryptedSyncImgTombstonesEntry, isLocalCryptoReady, setPersistedSyncImgTombstonesMap],
  );

  /** R3-P2-01 & R6-P2-02: 串行且严格要求落盘成功后才更新内存墓碑与版本号（失败时抛错，绝不静默丢弃） */
  const persistSyncImgTombstones = useCallback(
    (
      keys: Iterable<string>,
      guard?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null },
    ): Promise<void> =>
      withSyncImgTombstoneWriteLock(() => commitSyncImgTombstonesLocked(keys, guard)),
    [commitSyncImgTombstonesLocked, withSyncImgTombstoneWriteLock],
  );

  const clearPendingHistorySyncSends = useCallback(
    (
      filter?: { sessionId?: string; role?: "responder" | "requester"; targetDeviceId?: string },
      reason = "history_sync_aborted",
    ) => {
      for (const [msgId, entry] of [...pendingHistorySyncSendsRef.current.entries()]) {
        if (filter?.sessionId && entry.sessionId !== filter.sessionId) continue;
        if (filter?.role && entry.role !== filter.role) continue;
        if (filter?.targetDeviceId && entry.targetDeviceId !== filter.targetDeviceId) continue;
        clearTimeout(entry.timer);
        pendingHistorySyncSendsRef.current.delete(msgId);
        entry.reject(new Error(reason));
      }
    },
    [],
  );

  const isSyncImageOwnerAlive = useCallback(
    (state: {
      originDeviceId: string;
      fileId: string;
      localStorageId: string;
      contactId: number | null;
      groupId: string | null;
    }): boolean => {
      const imgKey = `${state.originDeviceId}:${state.fileId}`;
      if (
        tombstonedStorageIdsRef.current.has(state.localStorageId) ||
        tombstonedStorageIdsRef.current.has(imgKey) ||
        tombstonedStorageIdsRef.current.has(state.fileId)
      ) {
        return false;
      }
      if (state.contactId !== null && !contactsRef.current.some((c) => c.id === state.contactId)) {
        return false;
      }
      if (state.groupId !== null && !groupsRef.current.some((g) => g.id === state.groupId)) {
        return false;
      }
      return true;
    },
    [],
  );

  const persistIncomingSyncImageState = useCallback(
    async (
      state: {
        originDeviceId: string;
        fileId: string;
        localStorageId: string;
        fileKey: Uint8Array;
        meta: SyncOutAttachmentPayload["attachment"];
        receivedChunks: Set<number>;
        contactId: number | null;
        groupId: string | null;
        peerFpr: string | null;
      },
      guard: { isCurrent: () => boolean; wsEpoch: string; writeToken: number | null },
    ): Promise<void> => {
      if (!guard.isCurrent() || !isSyncImageOwnerAlive(state)) {
        throw new Error("会话已锁定或同步图片所属会话已删除");
      }
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      if (!myFpr) throw new Error("身份未就绪");
      const payloadJson = JSON.stringify({
        kind: "sync-image",
        originDeviceId: state.originDeviceId,
        fileId: state.fileId,
        localStorageId: state.localStorageId,
        fileKeyB64: b64(state.fileKey),
        meta: state.meta,
        receivedChunks: [...state.receivedChunks].sort((a, b) => a - b),
        peerFpr: state.peerFpr,
      });
      const encryptedPayload = await pqSession.encryptLocalStringWithSession(null, payloadJson, "file-transfer");
      // R5-P2-01: 仅将存活校验 + fileTransferUpsert + 清单序号递增置于墓碑写锁内，与 contactDeleteGuarded 严格串行化且不阻塞外部慢加密
      await withSyncImgTombstoneWriteLock(async () => {
        if (!guard.isCurrent()) {
          throw new Error("会话已锁定，同步图片元数据写入已中止");
        }
        if (!isSyncImageOwnerAlive(state)) {
          throw new Error("SYNC_IMAGE_OWNER_DELETED");
        }
        await tauri.fileTransferUpsert(
          {
            storageId: state.localStorageId,
            fileId: state.fileId,
            senderFpr: myFpr,
            direction: "out",
            contactId: state.contactId,
            groupId: state.groupId,
            status: "sync-receiving",
            verified: false,
            payload: encryptedPayload,
            updatedAt: Date.now(),
          },
          guard.wsEpoch || undefined,
          guard.writeToken ?? undefined,
        );
        syncImgManifestSeqRef.current += 1;
      });
    },
    [isSyncImageOwnerAlive, withSyncImgTombstoneWriteLock],
  );

  const cleanupAttachmentsFromMessages = useCallback(
    async (
      msgs: Message[],
      convScope?: {
        contactId?: number | null;
        contactFpr?: string | null;
        groupId?: string | null;
        /** 已在 contact_delete_guarded 等单事务中原子提交墓碑时跳过重复写入 */
        skipTombstonePersist?: boolean;
      },
    ) => {
      const cleanupStartEpoch = sessionEpochRef.current;
      const cleanupWriteToken = activeWriteTokenRef.current;
      const cleanupWsEpoch = workspaceEpochRef.current;
      const isCleanupSessionAlive = () =>
        sessionEpochRef.current === cleanupStartEpoch &&
        activeWriteTokenRef.current === cleanupWriteToken &&
        unlockedRef.current;
      const contactFpr =
        normalizeFpr(convScope?.contactFpr) ||
        (convScope?.contactId != null
          ? normalizeFpr(contactsRef.current.find((c) => c.id === convScope.contactId)?.fingerprint)
          : "");
      // P1-07: 在首个 await 之前同步推进删除代次并登记被删会话范围，使并发在途的 OOO/分片写盘返回后立即感知并回滚
      const nextDelGen = convDeleteGenRef.current + 1;
      convDeleteGenRef.current = nextDelGen;
      if (convScope?.contactId != null || convScope?.groupId != null) {
        deletedConvEventsRef.current.push({
          gen: nextDelGen,
          contactId: convScope?.contactId ?? null,
          contactFpr,
          groupId: convScope?.groupId ?? null,
        });
        if (deletedConvEventsRef.current.length > 128) {
          deletedConvEventsRef.current.splice(0, deletedConvEventsRef.current.length - 128);
        }
      }
      const attachmentIds = new Set<string>();
      const transferIds = new Set<string>();
      const syncImgTombstoneKeys = new Set<string>();
      for (const m of msgs) {
        const att = parseAttachmentMessage(m.body);
        if (att) {
          const sid = att.storageId ?? att.fileId;
          attachmentIds.add(sid);
          transferIds.add(sid);
          syncImgTombstoneKeys.add(sid);
          if (att.storageId) {
            attachmentIds.add(att.fileId);
            transferIds.add(att.fileId);
            syncImgTombstoneKeys.add(att.fileId);
          }
        }
      }
      // Round-10 Important 2: 在首个 await 之前同步按原会话范围清理待确认附件追踪记录（含 finalizing 项）并标记墓碑/中止上传，
      // 严禁在异步 fileTransferList() 返回后跨档案按相同数字联系人 ID 误删新档案路由！
      const prunePendingAttachmentTrackersForCleanup = (extraIds?: Set<string>) => {
        if (!isCleanupSessionAlive()) return;
        let removedAny = false;
        for (const [pendSid, pendRec] of [...pendingAttachmentDeliveryRef.current.entries()]) {
          const matchScope =
            !extraIds &&
            ((convScope?.contactId != null && pendRec.targetKey === String(convScope.contactId)) ||
              (convScope?.groupId != null && pendRec.targetKey === convScope.groupId));
          const matchId = extraIds ? extraIds.has(pendSid) : attachmentIds.has(pendSid);
          if (matchId || matchScope) {
            // Round-11 Important 2: 并发在 snapMsgs 之后入队的外发附件仅按范围命中时，同样加入物理删除集合，杜绝已验证副本残留磁盘
            if (matchScope) {
              attachmentIds.add(pendSid);
              transferIds.add(pendSid);
            }
            tombstonedStorageIdsRef.current.add(pendSid);
            const ctrl = fileAbortersRef.current.get(pendSid);
            if (ctrl) {
              ctrl.abort();
              fileAbortersRef.current.delete(pendSid);
            }
            pendingAttachmentDeferredQueuedRef.current.delete(pendSid);
            for (const pid of pendRec.trackedPacketMsgIds) {
              if (attachmentPacketToParentRef.current.get(pid) === pendSid) {
                attachmentPacketToParentRef.current.delete(pid);
              }
            }
            pendingAttachmentDeliveryRef.current.delete(pendSid);
            removedAny = true;
          }
        }
        if (removedAny) {
          void persistPendingAttachmentDeliveries({
            startEpoch: cleanupStartEpoch,
            wsEpoch: cleanupWsEpoch,
            writeToken: cleanupWriteToken,
          });
        }
      };
      prunePendingAttachmentTrackersForCleanup();
      // Round-12 Minor 2: 同步移除已删除会话/附件的传输卡片状态，杜绝残留 sending 卡片
      if (attachmentIds.size > 0 || transferIds.size > 0 || convScope?.contactId != null || convScope?.groupId != null) {
        setFileTransfers((prev) => {
          let changed = false;
          const next = { ...prev };
          for (const [k, item] of Object.entries(prev)) {
            const matchScope =
              (convScope?.contactId != null && item.contactId === convScope.contactId) ||
              (convScope?.groupId != null && item.groupId === convScope.groupId);
            if (attachmentIds.has(k) || transferIds.has(k) || attachmentIds.has(item.fileId) || matchScope) {
              delete next[k];
              changed = true;
            }
          }
          return changed ? next : prev;
        });
      }
      // Round-12 Important 2: 首个 await 之前先将未被引用的待删物理槽位持久化至本档案 pendingAttachmentDeletionsEnc，
      // 确保锁屏中断清理或单次 attachmentDelete 失败后于原档案下次解锁自动补删已验证副本
      const enqueuePendingPhysicalDeletions = (candidates: Iterable<string>): boolean => {
        if (!isCleanupSessionAlive()) return false;
        const referencedElsewhere = new Set<string>();
        for (const list of Object.values(messagesRef.current)) {
          for (const m of list) {
            const att = parseAttachmentMessage(m.body);
            if (att) {
              referencedElsewhere.add(att.storageId ?? att.fileId);
              referencedElsewhere.add(att.fileId);
            }
          }
        }
        let added = false;
        for (const sid of candidates) {
          if (!/^[0-9a-f]{16,64}$/i.test(sid)) continue;
          if (referencedElsewhere.has(sid)) continue;
          if (!pendingAttachmentDeletionsRef.current.has(sid)) {
            pendingAttachmentDeletionsRef.current.add(sid);
            added = true;
          }
        }
        return added;
      };
      const queuedInitialDeletions = enqueuePendingPhysicalDeletions(attachmentIds);
      if (queuedInitialDeletions) {
        await persistPendingAttachmentDeletions({
          startEpoch: cleanupStartEpoch,
          wsEpoch: cleanupWsEpoch,
          writeToken: cleanupWriteToken,
        });
        if (!isCleanupSessionAlive()) return;
      }
      // 同时中止该会话内仍在进行的收发传输，并标记 tombstone 阻断晚到分片重建残片（P1-07）
      for (const [sid, st] of incomingFilesRef.current.entries()) {
        const matchContact = convScope?.contactId != null && st.contactId === convScope.contactId;
        const matchGroup = convScope?.groupId != null && st.groupId === convScope.groupId;
        if (attachmentIds.has(sid) || attachmentIds.has(st.manifest.fileId) || matchContact || matchGroup) {
          attachmentIds.add(sid);
          transferIds.add(sid);
          incomingFilesRef.current.delete(sid);
        }
      }
      // P1-15 & R3-P2-01: 同步中止并清零同会话内正在接收的多端同步图片状态与预清单分片缓冲，并持久化删除墓碑彻底阻断跨锁屏/重启晚到分片
      for (const [imgKey, st] of [...incomingSyncImagesRef.current.entries()]) {
        const matchContact =
          convScope?.contactId != null &&
          (st.contactId === convScope.contactId ||
            (contactFpr !== "" && st.peerFpr !== null && normalizeFpr(st.peerFpr) === contactFpr && st.groupId === null));
        const matchGroup = convScope?.groupId != null && st.groupId === convScope.groupId;
        if (
          attachmentIds.has(st.localStorageId) ||
          attachmentIds.has(st.fileId) ||
          matchContact ||
          matchGroup
        ) {
          attachmentIds.add(st.localStorageId);
          transferIds.add(st.localStorageId);
          tombstonedStorageIdsRef.current.add(st.localStorageId);
          tombstonedStorageIdsRef.current.add(st.fileId);
          tombstonedStorageIdsRef.current.add(imgKey);
          syncImgTombstoneKeys.add(st.localStorageId);
          syncImgTombstoneKeys.add(st.fileId);
          syncImgTombstoneKeys.add(imgKey);
          zeroizeBytes(st.fileKey);
          incomingSyncImagesRef.current.delete(imgKey);
        }
      }
      for (const [imgKey, list] of [...pendingSyncImgChunksRef.current.entries()]) {
        const shouldPurge =
          tombstonedStorageIdsRef.current.has(imgKey) ||
          list.some(
            (item) =>
              attachmentIds.has(item.payload.storageKey) ||
              attachmentIds.has(item.payload.fileId) ||
              tombstonedStorageIdsRef.current.has(item.payload.storageKey),
          );
        if (shouldPurge) {
          for (const item of list) {
            const estBytes = Math.ceil((item.payload.ctB64.length * 3) / 4);
            pendingSyncImgBytesRef.current = Math.max(0, pendingSyncImgBytesRef.current - estBytes);
            tombstonedStorageIdsRef.current.add(item.payload.storageKey);
            tombstonedStorageIdsRef.current.add(item.payload.fileId);
            syncImgTombstoneKeys.add(item.payload.storageKey);
            syncImgTombstoneKeys.add(item.payload.fileId);
            attachmentIds.add(item.payload.storageKey);
            transferIds.add(item.payload.storageKey);
          }
          tombstonedStorageIdsRef.current.add(imgKey);
          syncImgTombstoneKeys.add(imgKey);
          pendingSyncImgChunksRef.current.delete(imgKey);
        }
      }
      // P1-07: 同步清理内存与持久化中的 pending-ooo 预清单分片，避免删除联系人/群聊后孤儿 OOO 日志残留
      for (const [oooKey, entry] of incomingOutOfOrderRef.current.entries()) {
        const matchContact =
          convScope?.contactId != null &&
          (entry.contactId === convScope.contactId || (contactFpr !== "" && entry.senderFpr === contactFpr && entry.groupId === null));
        const matchGroup = convScope?.groupId != null && entry.groupId === convScope.groupId;
        if (matchContact || matchGroup) {
          tombstonedStorageIdsRef.current.add(oooKey);
          transferIds.add(`ooo_${oooKey}`);
          for (const item of entry.chunks.values()) {
            const estBytes = item.chunk.ctB64.length + item.chunk.nonceB64.length + 128;
            incomingOutOfOrderBytesRef.current = Math.max(0, incomingOutOfOrderBytesRef.current - estBytes);
            transferIds.add(item.storageId);
          }
          incomingOutOfOrderRef.current.delete(oooKey);
        }
      }
      if (convScope?.contactId != null || contactFpr !== "" || convScope?.groupId != null) {
        try {
          const persisted = await tauri.fileTransferList();
          if (!isCleanupSessionAlive()) return;
          for (const rec of persisted) {
            let syncPeerFpr = "";
            if (rec.status === "sync-receiving" && rec.payload && isLocalCryptoReady()) {
              try {
                const plain = await pqSession.decryptLocalStringWithSession(null, rec.payload, "file-transfer", {
                  allowLegacyPlaintext: false,
                });
                if (!isCleanupSessionAlive()) return;
                const parsed = JSON.parse(plain) as { peerFpr?: string | null };
                if (typeof parsed.peerFpr === "string") syncPeerFpr = normalizeFpr(parsed.peerFpr);
              } catch {
                // 忽略无法解密条目
              }
            }
            if (!isCleanupSessionAlive()) return;
            const matchContact =
              (convScope?.contactId != null && rec.contactId === convScope.contactId) ||
              (contactFpr !== "" &&
                rec.groupId === null &&
                (normalizeFpr(rec.senderFpr) === contactFpr || syncPeerFpr === contactFpr));
            const matchGroup = convScope?.groupId != null && rec.groupId === convScope.groupId;
            if (matchContact || matchGroup || transferIds.has(rec.storageId) || attachmentIds.has(rec.fileId)) {
              transferIds.add(rec.storageId);
              tombstonedStorageIdsRef.current.add(rec.storageId);
              syncImgTombstoneKeys.add(rec.storageId);
              if (rec.fileId) {
                tombstonedStorageIdsRef.current.add(rec.fileId);
                syncImgTombstoneKeys.add(rec.fileId);
              }
              if (rec.storageId.startsWith("ooo_")) {
                const rawKey = rec.storageId.slice(4).split(":")[0];
                if (rawKey) tombstonedStorageIdsRef.current.add(rawKey);
              } else if (/^[0-9a-f]{16,64}$/.test(rec.storageId)) {
                attachmentIds.add(rec.storageId);
              }
            }
          }
        } catch {
          // 忽略列表读取不支持的精简测试替身
        }
      }
      if (!isCleanupSessionAlive()) return;
      for (const sid of attachmentIds) {
        tombstonedStorageIdsRef.current.add(sid);
        const ctrl = fileAbortersRef.current.get(sid);
        if (ctrl) {
          ctrl.abort();
          fileAbortersRef.current.delete(sid);
        }
      }
      // 仅对原会话仍存活时由 fileTransferList 补充发现的 storageId 补做一次精确清理（显式绑定原代次与令牌）
      prunePendingAttachmentTrackersForCleanup(attachmentIds);
      if (enqueuePendingPhysicalDeletions(attachmentIds)) {
        await persistPendingAttachmentDeletions({
          startEpoch: cleanupStartEpoch,
          wsEpoch: cleanupWsEpoch,
          writeToken: cleanupWriteToken,
        });
        if (!isCleanupSessionAlive()) return;
      }
      const effectiveCleanupWsEpoch =
        resolveSameSessionWsEpoch(cleanupStartEpoch, cleanupWriteToken, cleanupWsEpoch) || undefined;
      const effectiveCleanupWriteToken = cleanupWriteToken ?? undefined;
      const errs: string[] = [];
      let tombstonePersistFailed = false;
      if (!convScope?.skipTombstonePersist && syncImgTombstoneKeys.size > 0) {
        try {
          await persistSyncImgTombstones(syncImgTombstoneKeys);
        } catch (e) {
          tombstonePersistFailed = true;
          errs.push(e instanceof Error ? e.message : String(e));
        }
      }
      if (!isCleanupSessionAlive()) return;
      let completedAnyPhysicalDelete = false;
      let failedAnyPhysicalDelete = false;
      for (const sid of attachmentIds) {
        if (!/^[0-9a-f]{16,64}$/.test(sid)) continue;
        if (!isCleanupSessionAlive()) return;
        try {
          await tauri.attachmentDelete(sid, effectiveCleanupWsEpoch, effectiveCleanupWriteToken);
          if (!isCleanupSessionAlive()) return;
          if (pendingAttachmentDeletionsRef.current.delete(sid)) {
            completedAnyPhysicalDelete = true;
          }
        } catch (e) {
          failedAnyPhysicalDelete = true;
          errs.push(e instanceof Error ? e.message : String(e));
        }
      }
      if (!isCleanupSessionAlive()) return;
      if (completedAnyPhysicalDelete) {
        await persistPendingAttachmentDeletions({
          startEpoch: cleanupStartEpoch,
          wsEpoch: cleanupWsEpoch,
          writeToken: cleanupWriteToken,
        });
        if (!isCleanupSessionAlive()) return;
      }
      if (failedAnyPhysicalDelete && pendingAttachmentDeletionsRef.current.size > 0) {
        schedulePendingAttachmentDeletionsRetry({
          startEpoch: cleanupStartEpoch,
          wsEpoch: cleanupWsEpoch,
          writeToken: cleanupWriteToken,
        });
      }
      for (const tid of transferIds) {
        if (!/^[0-9a-f]{16,64}$/.test(tid) && !tid.startsWith("ooo_")) continue;
        if (!isCleanupSessionAlive()) return;
        // R3-P2-01: 若墓碑尚未持久落盘，保留对应同步传输检查点以便重试或后续恢复，绝不静默丢弃
        if (tombstonePersistFailed && syncImgTombstoneKeys.has(tid)) continue;
        try {
          await tauri.fileTransferDelete(tid, effectiveCleanupWsEpoch, effectiveCleanupWriteToken);
        } catch (e) {
          const msg = e instanceof Error ? e.message : String(e);
          if (!/unknown|unsupported|未实现|未知/i.test(msg)) errs.push(msg);
        }
      }
      if (errs.length > 0 && isCleanupSessionAlive()) {
        toast(`部分附件清理失败，将在下次重启后重试：${errs[0]}`, "error");
      }
    },
    [
      persistPendingAttachmentDeletions,
      persistPendingAttachmentDeliveries,
      persistSyncImgTombstones,
      resolveSameSessionWsEpoch,
      schedulePendingAttachmentDeletionsRetry,
      toast,
    ],
  );

  /** R7-P2-01: 在 withSyncImgTombstoneWriteLock 下串行提交群聊同步图片墓碑、删除群记录并同步移除 groupsRef，彻底闭合群删与在途同步图片清单的竞态 */
  const deleteGroupWithTombstones = useCallback(
    async (
      groupId: string,
      opts: {
        isGuardActive: () => boolean;
        startEpoch: number;
        wsEpoch?: string;
        writeToken?: number | null;
      },
    ): Promise<{ deleted: boolean; snapMsgs: Message[] }> => {
      const { isGuardActive, startEpoch, wsEpoch, writeToken } = opts;
      let snapMsgs: Message[] = [];
      let deleted = false;
      for (let attempt = 0; attempt < 5; attempt += 1) {
        if (!isGuardActive()) return { deleted: false, snapMsgs };
        const seqBefore = syncImgManifestSeqRef.current;
        const tombVerBefore = syncImgTombstoneVersionRef.current;
        snapMsgs = [...(messagesRef.current[groupId] ?? [])];
        const syncImgKeys = await collectSyncImageTombstoneKeys(snapMsgs, { groupId });
        if (!isGuardActive()) return { deleted: false, snapMsgs };
        const builtTomb =
          syncImgKeys.size > 0
            ? await buildEncryptedSyncImgTombstonesEntry(syncImgKeys, {
                startEpoch,
                wsEpoch: wsEpoch ?? "",
                writeToken: writeToken ?? null,
              })
            : null;
        if (!isGuardActive()) return { deleted: false, snapMsgs };
        const retryNeeded = await withSyncImgTombstoneWriteLock(async () => {
          if (!isGuardActive()) return false;
          const changed =
            syncImgManifestSeqRef.current !== seqBefore ||
            syncImgTombstoneVersionRef.current !== tombVerBefore;
          if (changed && attempt < 4) {
            return true;
          }
          let finalBuiltTomb = builtTomb;
          if (changed) {
            snapMsgs = [...(messagesRef.current[groupId] ?? [])];
            const latestKeys = await collectSyncImageTombstoneKeys(snapMsgs, { groupId });
            if (!isGuardActive()) return false;
            finalBuiltTomb =
              latestKeys.size > 0
                ? await buildEncryptedSyncImgTombstonesEntry(latestKeys, {
                    startEpoch,
                    wsEpoch: wsEpoch ?? "",
                    writeToken: writeToken ?? null,
                  })
                : null;
            if (!isGuardActive()) return false;
          }
          if (finalBuiltTomb) {
            await tauri.settingsSet(
              finalBuiltTomb.entry.key,
              finalBuiltTomb.entry.value,
              wsEpoch || undefined,
              writeToken ?? undefined,
            );
            if (!isGuardActive()) return false;
            setPersistedSyncImgTombstonesMap(finalBuiltTomb.candidate);
            for (const k of finalBuiltTomb.normalizedKeys) {
              tombstonedStorageIdsRef.current.add(k);
            }
          }
          await tauri.groupDelete(groupId, wsEpoch || undefined, writeToken ?? undefined);
          if (!isGuardActive()) return false;
          groupsRef.current = groupsRef.current.filter((x) => x.id !== groupId);
          setGroups(groupsRef.current);
          syncUnverifiedGroupIdsFromGroups(groupsRef.current);
          deleted = true;
          return false;
        });
        if (!retryNeeded) break;
      }
      if (!deleted || !isGuardActive()) return { deleted: false, snapMsgs };
      // Round-12 Important 1: 移除群聊内存消息前合并实时消息与旧快照，避免并发已送达附件（追踪器已清）遗漏物理删除
      const liveGroupMsgs = messagesRef.current[groupId] ?? [];
      const mergedGroupMsgMap = new Map<number, Message>();
      for (const m of snapMsgs) mergedGroupMsgMap.set(m.id, m);
      for (const m of liveGroupMsgs) mergedGroupMsgMap.set(m.id, m);
      const mergedGroupMsgs = [...mergedGroupMsgMap.values()];
      const { [groupId]: _removedRef, ...restRef } = messagesRef.current;
      messagesRef.current = restRef;
      setMessages((m) => {
        const { [groupId]: _removed, ...rest } = m;
        return rest;
      });
      pruneConversationReadWatermark(`group:${groupId}`);
      await cleanupAttachmentsFromMessages(mergedGroupMsgs, { groupId, skipTombstonePersist: true }).catch(() => {});
      return { deleted: true, snapMsgs: mergedGroupMsgs };
    },
    [
      buildEncryptedSyncImgTombstonesEntry,
      cleanupAttachmentsFromMessages,
      collectSyncImageTombstoneKeys,
      pruneConversationReadWatermark,
      setPersistedSyncImgTombstonesMap,
      syncUnverifiedGroupIdsFromGroups,
      withSyncImgTombstoneWriteLock,
    ],
  );

  const setMessageStatusLocal = useCallback(
    (
      key: string,
      id: number,
      status: Message["status"],
      guard?: { startEpoch: number; wsEpoch?: string; writeToken: number | null },
    ): Promise<boolean> => {
      // I-6 & Round-7 Minor 2: 状态单调守卫——严禁出站 read 回退至任意非 read（含 local），严禁 sent 回退至 sending/queued/partial/local
      const existingMsg = (messagesRef.current[key] ?? []).find((x) => x.id === id);
      if (
        existingMsg &&
        existingMsg.direction === "out" &&
        ((existingMsg.status === "read" && status !== "read") ||
          (existingMsg.status === "sent" &&
            (status === "sending" || status === "queued" || status === "partial" || status === "local")))
      ) {
        return Promise.resolve(true);
      }
      let dbPromise: Promise<boolean>;
      if (guard) {
        if (
          sessionEpochRef.current !== guard.startEpoch ||
          activeWriteTokenRef.current !== guard.writeToken ||
          !unlockedRef.current ||
          guard.writeToken === null
        ) {
          return Promise.resolve(false);
        }
        const fallbackEp = guard.wsEpoch ?? workspaceEpochRef.current;
        dbPromise = withSameSessionEpochRetry(guard.startEpoch, guard.writeToken, fallbackEp, (ep) =>
          tauri.messageSetStatus(id, status, ep || undefined, guard.writeToken ?? undefined),
        )
          .then(() => true)
          .catch(() => false);
      } else {
        const wsEpoch = workspaceEpochRef.current;
        const writeToken = activeWriteTokenRef.current;
        if (!unlockedRef.current || writeToken === null) return Promise.resolve(false);
        dbPromise = tauri
          .messageSetStatus(id, status, wsEpoch || undefined, writeToken)
          .then(() => true)
          .catch(() => false);
      }
      messagesRef.current = {
        ...messagesRef.current,
        [key]: (messagesRef.current[key] ?? []).map((x) => (x.id === id ? { ...x, status } : x)),
      };
      setMessages((m) => ({
        ...m,
        [key]: (m[key] ?? []).map((x) => (x.id === id ? { ...x, status } : x)),
      }));
      return dbPromise;
    },
    [withSameSessionEpochRetry],
  );
  const scheduleDeferredAttachmentStatusRetry = useCallback(() => {
    if (pendingAttachmentDeferredQueuedRef.current.size === 0) return;
    if (pendingAttachmentDeferredRetryTimerRef.current) return;
    const backoffs = [200, 500, 1500, 5000] as const;
    const delay = backoffs[Math.min(pendingAttachmentDeferredRetryCountRef.current, backoffs.length - 1)];
    pendingAttachmentDeferredRetryCountRef.current += 1;
    pendingAttachmentDeferredRetryTimerRef.current = setTimeout(() => {
      pendingAttachmentDeferredRetryTimerRef.current = null;
      flushDeferredQueuedAttachmentStatusesRef.current?.();
    }, delay);
  }, []);

  /** Minor 1 & I-6: 严格以 SQLite messageSetStatus 落盘成功为准提交附件最终投递状态；写入失败保留延迟队列并指数退避重试，杜绝界面提前显示 queued/sent 而库内仍停在 sending/queued */
  const commitAttachmentStatusDurable = useCallback(
    async (
      storageId: string,
      targetKey: string,
      msgRecordId: number,
      desiredStatus: Message["status"],
      guard: { startEpoch: number; wsEpoch: string; writeToken: number | null },
    ): Promise<boolean> => {
      const isGuardAlive = () =>
        sessionEpochRef.current === guard.startEpoch &&
        activeWriteTokenRef.current === guard.writeToken &&
        unlockedRef.current &&
        guard.writeToken !== null;
      if (!isGuardAlive()) return false;
      const curBefore = (messagesRef.current[targetKey] ?? []).find((x) => x.id === msgRecordId);
      if (!curBefore || curBefore.direction !== "out") {
        pendingAttachmentDeferredQueuedRef.current.delete(storageId);
        const liveOrphan = pendingAttachmentDeliveryRef.current.get(storageId);
        if (liveOrphan && liveOrphan.msgRecordId === msgRecordId) {
          void clearPendingAttachmentDelivery(storageId, {
            persist: true,
            startEpoch: guard.startEpoch,
            wsEpoch: guard.wsEpoch,
            writeToken: guard.writeToken,
          });
        }
        return true;
      }
      if (
        (curBefore.status === "read" && desiredStatus !== "read") ||
        (curBefore.status === "sent" && (desiredStatus === "sending" || desiredStatus === "queued"))
      ) {
        pendingAttachmentDeferredQueuedRef.current.delete(storageId);
        return true;
      }
      if (curBefore.status === desiredStatus) {
        pendingAttachmentDeferredQueuedRef.current.delete(storageId);
        return true;
      }
      if (desiredStatus === "failed") {
        if (curBefore.status !== "sending") {
          pendingAttachmentDeferredQueuedRef.current.delete(storageId);
          return true;
        }
      } else if (desiredStatus !== "queued" && desiredStatus !== "sent") {
        return setMessageStatusLocal(targetKey, msgRecordId, desiredStatus, guard);
      }
      // Round-6/7/8/9 Important B + Important 2:
      // 正向证据门禁——首次尝试及同会话代次刷新后的每一次重试执行 tauri.messageSetStatus("queued") 前，
      // 均严格重验同一父消息的活跃追踪器存在、基础路由已落盘（baseTrackerPersisted）且最新回执版本已持久化！
      const checkQueuedTrackerState = (): "ready" | "upgrade_sent" | "missing" | "stale_persist" => {
        const liveRec = pendingAttachmentDeliveryRef.current.get(storageId);
        if (liveRec && liveRec.msgRecordId === msgRecordId && liveRec.completedAwaitingSentCommit) {
          return "upgrade_sent";
        }
        if (!liveRec || liveRec.msgRecordId !== msgRecordId || liveRec.targetKey !== targetKey) {
          return "missing";
        }
        if (!liveRec.baseTrackerPersisted || liveRec.persistedReceiptVersion < liveRec.receiptVersion) {
          return "stale_persist";
        }
        return "ready";
      };
      const handleQueuedTrackerNotReady = (
        state: "upgrade_sent" | "missing" | "stale_persist",
      ): Promise<boolean> => {
        if (state === "upgrade_sent") {
          // Round-10 Minor 1: 递归提交 sent 成功后同步清理待提交追踪器，避免外层仍按 queued 跳过清理
          return commitAttachmentStatusDurable(storageId, targetKey, msgRecordId, "sent", guard).then((upgraded) => {
            if (upgraded) {
              void clearPendingAttachmentDelivery(storageId, {
                persist: true,
                startEpoch: guard.startEpoch,
                wsEpoch: guard.wsEpoch,
                writeToken: guard.writeToken,
              });
            }
            return upgraded;
          });
        }
        if (state === "missing") {
          pendingAttachmentDeferredQueuedRef.current.delete(storageId);
          return Promise.resolve(false);
        }
        const prev = pendingAttachmentDeferredQueuedRef.current.get(storageId);
        pendingAttachmentDeferredQueuedRef.current.set(storageId, {
          targetKey,
          msgRecordId,
          startEpoch: guard.startEpoch,
          wsEpoch: guard.wsEpoch,
          writeToken: guard.writeToken,
          desiredStatus: prev?.desiredStatus === "sent" ? "sent" : "queued",
          requiresTrackerPersisted: true,
        });
        if (!pendingAttachmentPersistRunningRef.current) {
          void persistPendingAttachmentDeliveries(guard);
        }
        scheduleDeferredAttachmentStatusRetry();
        return Promise.resolve(false);
      };
      if (desiredStatus === "queued") {
        const stBefore = checkQueuedTrackerState();
        if (stBefore !== "ready") {
          return handleQueuedTrackerNotReady(stBefore);
        }
      }
      let blockedQueuedState: "upgrade_sent" | "missing" | "stale_persist" | null = null;
      try {
        await withSameSessionEpochRetry(guard.startEpoch, guard.writeToken, guard.wsEpoch, (ep) => {
          if (desiredStatus === "queued") {
            const stAttempt = checkQueuedTrackerState();
            if (stAttempt !== "ready") {
              blockedQueuedState = stAttempt;
              throw new Error("queued_tracker_not_ready");
            }
          }
          return tauri.messageSetStatus(msgRecordId, desiredStatus, ep || undefined, guard.writeToken ?? undefined);
        });
        if (!isGuardAlive()) return false;
        pendingAttachmentDeferredQueuedRef.current.delete(storageId);
        pendingAttachmentDeferredRetryCountRef.current = 0;
        const curAfter = (messagesRef.current[targetKey] ?? []).find((x) => x.id === msgRecordId);
        if (!curAfter || curAfter.status === "read") return true;
        if (curAfter.status === "sent" && desiredStatus === "queued") return true;
        if (desiredStatus === "failed" && curAfter.status !== "sending") return true;
        const liveRecNow = pendingAttachmentDeliveryRef.current.get(storageId);
        if (desiredStatus === "queued" && liveRecNow && liveRecNow.msgRecordId === msgRecordId) {
          liveRecNow.finalizing = false;
        }
        const shouldUpgradeToSent =
          desiredStatus === "queued" &&
          liveRecNow !== undefined &&
          liveRecNow.msgRecordId === msgRecordId &&
          (liveRecNow.completedAwaitingSentCommit === true ||
            (!liveRecNow.sending && liveRecNow.remainingQueuedMsgIds.size === 0));
        messagesRef.current = {
          ...messagesRef.current,
          [targetKey]: (messagesRef.current[targetKey] ?? []).map((x) =>
            x.id === msgRecordId ? { ...x, status: desiredStatus } : x,
          ),
        };
        setMessages((m) => ({
          ...m,
          [targetKey]: (m[targetKey] ?? []).map((x) =>
            x.id === msgRecordId ? { ...x, status: desiredStatus } : x,
          ),
        }));
        if (shouldUpgradeToSent) {
          const upgraded = await commitAttachmentStatusDurable(storageId, targetKey, msgRecordId, "sent", guard);
          if (upgraded) {
            void clearPendingAttachmentDelivery(storageId, {
              persist: true,
              startEpoch: guard.startEpoch,
              wsEpoch: guard.wsEpoch,
              writeToken: guard.writeToken,
            });
          }
          return upgraded;
        }
        return true;
      } catch {
        if (!isGuardAlive()) return false;
        if (blockedQueuedState !== null) {
          return handleQueuedTrackerNotReady(blockedQueuedState);
        }
        const prev = pendingAttachmentDeferredQueuedRef.current.get(storageId);
        const mergedDesired: "queued" | "sent" | "failed" =
          desiredStatus === "failed"
            ? "failed"
            : prev?.desiredStatus === "sent" || desiredStatus === "sent"
              ? "sent"
              : "queued";
        pendingAttachmentDeferredQueuedRef.current.set(storageId, {
          targetKey,
          msgRecordId,
          startEpoch: guard.startEpoch,
          wsEpoch: guard.wsEpoch,
          writeToken: guard.writeToken,
          desiredStatus: mergedDesired,
          requiresTrackerPersisted: mergedDesired === "queued",
        });
        scheduleDeferredAttachmentStatusRetry();
        return false;
      }
    },
    [
      clearPendingAttachmentDelivery,
      persistPendingAttachmentDeliveries,
      scheduleDeferredAttachmentStatusRetry,
      setMessageStatusLocal,
      withSameSessionEpochRetry,
    ],
  );

  flushDeferredQueuedAttachmentStatusesRef.current = () => {
    for (const [sid, deferred] of [...pendingAttachmentDeferredQueuedRef.current.entries()]) {
      if (pendingAttachmentDeferredFlushingRef.current.has(sid)) continue;
      if (
        sessionEpochRef.current !== deferred.startEpoch ||
        activeWriteTokenRef.current !== deferred.writeToken ||
        !unlockedRef.current ||
        deferred.writeToken === null
      ) {
        pendingAttachmentDeferredQueuedRef.current.delete(sid);
        continue;
      }
      const liveRec = pendingAttachmentDeliveryRef.current.get(sid);
      const curMsg = (messagesRef.current[deferred.targetKey] ?? []).find((x) => x.id === deferred.msgRecordId);
      if (!curMsg || curMsg.direction !== "out" || curMsg.status === "sent" || curMsg.status === "read") {
        pendingAttachmentDeferredQueuedRef.current.delete(sid);
        // Round-9 Minor 1: 父消息被删（!curMsg）或已终结时同步清理失去父消息的 finalizing/completed 追踪项
        if (
          liveRec &&
          liveRec.msgRecordId === deferred.msgRecordId &&
          (!curMsg || liveRec.completedAwaitingSentCommit || liveRec.finalizing)
        ) {
          void clearPendingAttachmentDelivery(sid, {
            persist: true,
            startEpoch: deferred.startEpoch,
            wsEpoch: deferred.wsEpoch,
            writeToken: deferred.writeToken,
          });
        }
        continue;
      }
      let targetStatus: "queued" | "sent" | "failed" | null;
      if (deferred.desiredStatus === "failed") {
        if (curMsg.status !== "sending") {
          pendingAttachmentDeferredQueuedRef.current.delete(sid);
          continue;
        }
        targetStatus = "failed";
      } else {
        const hasSameTracker = liveRec !== undefined && liveRec.msgRecordId === deferred.msgRecordId;
        targetStatus =
          deferred.desiredStatus === "sent" ||
          (hasSameTracker &&
            (liveRec.completedAwaitingSentCommit === true ||
              (!liveRec.sending && liveRec.remainingQueuedMsgIds.size === 0)))
            ? "sent"
            : hasSameTracker && !liveRec.sending
              ? "queued"
              : null;
        if (!targetStatus) {
          if (!hasSameTracker) {
            // 无有效追踪器时不得继续保留无效 queued 延迟项
            pendingAttachmentDeferredQueuedRef.current.delete(sid);
          }
          continue;
        }
        if (targetStatus === "queued" && curMsg.status !== "sending") {
          pendingAttachmentDeferredQueuedRef.current.delete(sid);
          continue;
        }
        if (targetStatus === "sent" && curMsg.status !== "sending" && curMsg.status !== "queued") {
          pendingAttachmentDeferredQueuedRef.current.delete(sid);
          continue;
        }
        // Round-6/7/8 Important B: 任何 queued 重试都必须确认同一父消息的有效追踪器存在、基础路由已落盘且最新回执版本已持久化
        if (
          targetStatus === "queued" &&
          (!hasSameTracker || !liveRec.baseTrackerPersisted || liveRec.persistedReceiptVersion < liveRec.receiptVersion)
        ) {
          if (hasSameTracker && !pendingAttachmentPersistRunningRef.current) {
            void persistPendingAttachmentDeliveries({
              startEpoch: deferred.startEpoch,
              wsEpoch: deferred.wsEpoch,
              writeToken: deferred.writeToken,
            });
          }
          continue;
        }
      }
      pendingAttachmentDeferredFlushingRef.current.add(sid);
      void (async () => {
        try {
          const ok = await commitAttachmentStatusDurable(sid, deferred.targetKey, deferred.msgRecordId, targetStatus, {
            startEpoch: deferred.startEpoch,
            wsEpoch: deferred.wsEpoch,
            writeToken: deferred.writeToken,
          });
          if (ok && targetStatus === "sent") {
            void clearPendingAttachmentDelivery(sid, {
              persist: true,
              startEpoch: deferred.startEpoch,
              wsEpoch: deferred.wsEpoch,
              writeToken: deferred.writeToken,
            });
          }
        } finally {
          pendingAttachmentDeferredFlushingRef.current.delete(sid);
        }
      })();
    }
  };

  const clearPendingRelayMessages = useCallback(() => {
    pendingRelayMessagesRef.current = [];
    inFlightKeyLookupsRef.current.clear();
  }, []);

  const abortHistorySyncSessions = useCallback(
    (clearUi = true) => {
      clearPendingHistorySyncSends(undefined, "history_sync_aborted");
      clearAwaitingDoneAckResponder();
      const inc = incomingHistoryRuntimeRef.current;
      if (inc) {
        inc.cancelled = true;
        if (inc.expiryTimer) {
          clearTimeout(inc.expiryTimer);
          inc.expiryTimer = null;
        }
        for (const w of inc.ackWaiters.values()) {
          clearTimeout(w.timer);
          w.reject(new Error("history_sync_aborted"));
        }
        inc.ackWaiters.clear();
        incomingHistoryRuntimeRef.current = null;
      }
      const out = outgoingHistoryRuntimeRef.current;
      if (out) {
        out.cancelled = true;
        if (out.expiryTimer) {
          clearTimeout(out.expiryTimer);
          out.expiryTimer = null;
        }
        outgoingHistoryRuntimeRef.current = null;
      }
      if (clearUi) {
        setIncomingHistorySync(null);
        setOutgoingHistorySync(null);
      }
    },
    [clearPendingHistorySyncSends],
  );

  const clearSyncRuntimeBuffers = useCallback(() => {
    pendingSyncOutMirrorsRef.current.clear();
    pendingSyncMessagesRef.current = [];
    for (const st of incomingSyncImagesRef.current.values()) {
      zeroizeBytes(st.fileKey);
    }
    incomingSyncImagesRef.current.clear();
    pendingSyncImgChunksRef.current.clear();
    pendingSyncImgBytesRef.current = 0;
    abortHistorySyncSessions(true);
  }, [abortHistorySyncSessions]);

  const ensureDeviceIdentity = useCallback(async (expectedEpoch?: number): Promise<{ deviceId: string; deviceName: string }> => {
    if (deviceIdRef.current && isValidDeviceId(deviceIdRef.current)) {
      const name = deviceNameRef.current || defaultDeviceName();
      if (!deviceNameRef.current) {
        deviceNameRef.current = name;
        setDeviceName(name);
      }
      return { deviceId: deviceIdRef.current, deviceName: name };
    }
    const [rawId, rawName] = await Promise.all([
      tauri.settingsGet(DEVICE_ID_SETTING).catch(() => null),
      tauri.settingsGet(DEVICE_NAME_SETTING).catch(() => null),
    ]);
    if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
      return { deviceId: "", deviceName: "" };
    }
    const nextId = isValidDeviceId(rawId) ? rawId : generateDeviceId();
    const nextName = sanitizeDeviceName(rawName) || defaultDeviceName();
    if (!isValidDeviceId(rawId)) {
      await tauri.settingsSet(DEVICE_ID_SETTING, nextId).catch(() => {});
    }
    if (!sanitizeDeviceName(rawName)) {
      await tauri.settingsSet(DEVICE_NAME_SETTING, nextName).catch(() => {});
    }
    if (expectedEpoch !== undefined && sessionEpochRef.current !== expectedEpoch) {
      return { deviceId: "", deviceName: "" };
    }
    deviceIdRef.current = nextId;
    deviceNameRef.current = nextName;
    setDeviceId(nextId);
    setDeviceName(nextName);
    return { deviceId: nextId, deviceName: nextName };
  }, []);

  const emitSelfSyncPayload = useCallback(
    async (payload: SyncPayload): Promise<boolean> => {
      const client = relayClientRef.current;
      const curId = identityRef.current;
      if (
        !client ||
        client.status !== "online" ||
        !relayDeviceSyncEnabledRef.current ||
        relayDeviceCountRef.current <= 1 ||
        !curId ||
        !pqMetaRef.current ||
        !pqSession.isPqUnlocked() ||
        !deviceIdRef.current
      ) {
        return false;
      }
      const startEpoch = sessionEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const startConnGen = client.getConnectionGen();
      const myFpr = normalizeFpr(curId.fingerprint);
      if (!myFpr) return false;
      try {
        const myBundle = myBundleRef.current ?? (await refreshMyBundle());
        if (
          sessionEpochRef.current !== startEpoch ||
          activeWriteTokenRef.current !== writeToken ||
          relayClientRef.current !== client ||
          client.getConnectionGen() !== startConnGen ||
          client.status !== "online"
        ) {
          return false;
        }
        const msgId = randomMsgId();
        const seal = await pqSession.sealV2WithActive(
          encodeSyncPayload(payload),
          myFpr,
          [{ fpr: myFpr, bundle: myBundle }],
          {
            bundle: myBundle,
            ctx: { roomId: selfSyncRoomId(myFpr), msgId, recipients: [myFpr] },
            padBucket: settingsRef.current.padSealedMessages !== false,
          },
        );
        if (
          sessionEpochRef.current !== startEpoch ||
          activeWriteTokenRef.current !== writeToken ||
          relayClientRef.current !== client ||
          client.getConnectionGen() !== startConnGen ||
          client.status !== "online"
        ) {
          return false;
        }
        // P1-01: 使用传输感知分块器并严格对齐默认 Rust 中继 8192 B / 128 块上限，避免默认 Rust 服务端以 bad_blocks 拒绝
        const blocks = splitMessageForNetwork(sealToBytes(seal), DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId,
        }).map((b) => b.text);
        return client.syncSend(msgId, blocks);
      } catch {
        return false;
      }
    },
    [],
  );

  const drainPendingSyncMessages = useCallback(
    (filter: { peerFpr?: string; groupId?: string }) => {
      const targetPeer = filter.peerFpr ? normalizeFpr(filter.peerFpr) : undefined;
      const targetGroup = filter.groupId ?? undefined;
      if (!targetPeer && !targetGroup) return;
      const run = async () => {
        const isCurrent = (e: (typeof pendingSyncMessagesRef.current)[number]) =>
          sessionEpochRef.current === e.startEpoch &&
          activeWriteTokenRef.current === e.writeToken &&
          unlockedRef.current &&
          isLocalCryptoReady() &&
          relayClientRef.current === e.client &&
          e.client.status === "online" &&
          e.client.getConnectionGen() === e.connGen;
        const kept: typeof pendingSyncMessagesRef.current = [];
        const ready: typeof pendingSyncMessagesRef.current = [];
        for (const e of pendingSyncMessagesRef.current) {
          if (!isCurrent(e)) continue;
          const matches =
            (targetPeer !== undefined && e.peerFpr === targetPeer) ||
            (targetGroup !== undefined && e.groupId === targetGroup);
          if (!matches) {
            kept.push(e);
            continue;
          }
          if (e.peerFpr && !contactsRef.current.some((c) => normalizeFpr(c.fingerprint) === e.peerFpr)) {
            kept.push(e);
            continue;
          }
          if (e.groupId && !groupsRef.current.some((g) => g.id === e.groupId)) {
            kept.push(e);
            continue;
          }
          ready.push(e);
        }
        pendingSyncMessagesRef.current = kept;
        for (const e of ready) {
          if (!isCurrent(e)) break;
          const handler = handleSelfSyncMessageRef.current;
          if (!handler) break;
          await handler(e.fromDeviceId, e.outerMsgId, e.blocks, e.queueId, {
            client: e.client,
            connGen: e.connGen,
            startEpoch: e.startEpoch,
            writeToken: e.writeToken,
            attempt: e.attempts + 1,
          });
        }
      };
      pendingSyncDrainChainRef.current = pendingSyncDrainChainRef.current.then(run, run);
    },
    [isLocalCryptoReady],
  );

  const requestRelayKeyLookupOnce = useCallback(
    (client: RelayClient | null, connGen: number, normFpr: string) => {
      if (!client || !normFpr || client.status !== "online" || client.getConnectionGen() !== connGen) {
        return;
      }
      const lookupKey = `${connGen}:${normFpr}`;
      if (inFlightKeyLookupsRef.current.has(lookupKey)) return;
      inFlightKeyLookupsRef.current.add(lookupKey);
      if (!client.keyLookup(normFpr)) {
        inFlightKeyLookupsRef.current.delete(lookupKey);
      }
    },
    [],
  );

  const enqueuePendingRelayMessage = useCallback((item: PendingRelayIncomingMessage): boolean => {
    const list = pendingRelayMessagesRef.current;
    const dup = list.find((x) =>
      item.queueId !== undefined
        ? x.client === item.client && x.connGen === item.connGen && x.queueId === item.queueId
        : x.client === item.client &&
          x.connGen === item.connGen &&
          x.from === item.from &&
          x.groupId === item.groupId &&
          x.outerMsgId === item.outerMsgId,
    );
    if (dup) {
      dup.attempts = Math.max(dup.attempts, item.attempts);
      dup.needsBundle = dup.needsBundle || item.needsBundle;
      if (dup.queuedAt === undefined && item.queuedAt !== undefined) {
        dup.queuedAt = item.queuedAt;
      }
      return true;
    }
    if (list.length >= MAX_PENDING_RELAY_MESSAGES) {
      return false;
    }
    list.push(item);
    return true;
  }, []);

  const drainPendingRelayMessages = useCallback(
    (filter: { senderFpr?: string; groupId?: string }) => {
      const targetSender = filter.senderFpr ? normalizeFpr(filter.senderFpr) : undefined;
      const targetGroup = filter.groupId ?? undefined;
      if (!targetSender && !targetGroup) return;

      const run = async () => {
        const isEntrySessionValid = (e: PendingRelayIncomingMessage) =>
          sessionEpochRef.current === e.startEpoch &&
          activeWriteTokenRef.current === e.writeToken &&
          unlockedRef.current &&
          isLocalCryptoReady() &&
          relayClientRef.current === e.client &&
          e.client.status === "online" &&
          e.client.getConnectionGen() === e.connGen;

        const kept: PendingRelayIncomingMessage[] = [];
        const readyToReplay: PendingRelayIncomingMessage[] = [];
        for (const e of pendingRelayMessagesRef.current) {
          if (!isEntrySessionValid(e)) {
            continue;
          }
          const matches =
            (targetSender !== undefined && e.from === targetSender) ||
            (targetGroup !== undefined && e.groupId === targetGroup);
          if (!matches) {
            kept.push(e);
            continue;
          }
          // 群状态尚未就绪时暂不消耗重放次数，等 handleGroupState 落库后再触发
          if (e.groupId !== null && !groupsRef.current.some((g) => g.id === e.groupId)) {
            kept.push(e);
            continue;
          }
          // 群已就绪但发送者公钥查钥仍在途中时暂不消耗重放次数，等 onKey 返回后再触发
          const senderContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === e.from);
          const needsFetch = !senderContact || (e.needsBundle && !parseContactBundle(senderContact));
          if (needsFetch) {
            const lookupKey = `${e.connGen}:${e.from}`;
            if (!inFlightKeyLookupsRef.current.has(lookupKey)) {
              requestRelayKeyLookupOnce(e.client, e.connGen, e.from);
            }
            kept.push(e);
            continue;
          }
          readyToReplay.push(e);
        }
        pendingRelayMessagesRef.current = kept;

        for (const e of readyToReplay) {
          if (!isEntrySessionValid(e)) break;
          const handler = handleNetworkMessageRef.current;
          if (!handler) break;
          await handler(e.from, e.groupId, e.outerMsgId, e.blocks, e.queueId, {
            client: e.client,
            connGen: e.connGen,
            startEpoch: e.startEpoch,
            writeToken: e.writeToken,
            attempt: e.attempts + 1,
            queuedAt: e.queuedAt,
          });
        }
      };

      pendingRelayDrainChainRef.current = pendingRelayDrainChainRef.current.then(run, run);
    },
    [isLocalCryptoReady, requestRelayKeyLookupOnce],
  );

  const registerPendingAck = useCallback(
    (msgId: string, key: string, id: number) => {
      const prev = sentAcksRef.current.get(msgId);
      if (prev) clearTimeout(prev.timer);
      const timer = setTimeout(() => {
        const cur = sentAcksRef.current.get(msgId);
        if (!cur || cur.id !== id) return;
        sentAcksRef.current.delete(msgId);
        setMessageStatusLocal(key, id, "failed");
        toast("消息发送确认超时，可在消息气泡上点击重试或复制密文块", "error");
      }, ACK_TIMEOUT_MS);
      sentAcksRef.current.set(msgId, { key, id, timer });
    },
    [setMessageStatusLocal, toast],
  );

  const settlePendingAck = useCallback(
    (msgId: string, status: Message["status"], errDetail?: { code?: string; message?: string }) => {
      const waiter = packetAckWaitersRef.current.get(msgId);
      if (waiter) {
        clearTimeout(waiter.timer);
        packetAckWaitersRef.current.delete(msgId);
        if (status === "failed") {
          const fallbackMsg = errDetail?.message?.trim() || "服务端拒绝或投递失败（可能是离线队列已满或网络中断）";
          waiter.reject(
            new PacketSendError(fallbackMsg, {
              code: errDetail?.code,
              serverMessage: errDetail?.message,
            }),
          );
        } else {
          waiter.resolve(status);
        }
      }
      const target = sentAcksRef.current.get(msgId);
      if (!target) return;
      clearTimeout(target.timer);
      sentAcksRef.current.delete(msgId);
      let effectiveStatus = status;
      // M-1: 若 delivered 回执早于 sent_ack 抵达，单调合并为 "sent"
      if (effectiveStatus === "queued" && earlyDeliveredReceiptsRef.current.delete(msgId)) {
        effectiveStatus = "sent";
      }
      // 严守状态单调性：若高速已读回执先于 sent_ack 抵达，绝不将 "read" 降级回 "queued"/"sent"
      if (effectiveStatus === "queued" || effectiveStatus === "sent") {
        const cur = (messagesRef.current[target.key] ?? []).find((x) => x.id === target.id);
        if (cur?.status === "read") return;
        if (effectiveStatus === "queued" && cur?.status === "sent") return;
      }
      setMessageStatusLocal(target.key, target.id, effectiveStatus);
    },
    [setMessageStatusLocal],
  );

  const loadMessagesFor = useCallback(
    async (
      cs: Contact[],
      gs: Group[],
      pqHandle: pqSession.LocalPqHandle | null = null,
    ): Promise<Record<string, Message[]>> => {
      const out: Record<string, Message[]> = {};
      for (const c of cs) out[String(c.id)] = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesList(c.id), pqHandle));
      for (const g of gs) out[g.id] = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesListByGroup(g.id), pqHandle));
      out[UNKNOWN_KEY] = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesList(null), pqHandle));
      return out;
    },
    [decryptMessageRows],
  );

  const refresh = useCallback(async () => {
    const cs = await tauri.contactsList();
    const gs = await tauri.groupsList();
    setContacts(cs);
    setGroups(gs);
    setMessages(await loadMessagesFor(cs, gs));
    setPartials(await tauri.partialList());
  }, [loadMessagesFor]);

  const refreshPresence = useCallback((extraFprs?: string[]) => {
    const fprs = new Set<string>();
    for (const c of contactsRef.current) if (c.fingerprint) fprs.add(c.fingerprint);
    for (const g of groupsRef.current) for (const m of g.members) fprs.add(m);
    for (const f of extraFprs ?? []) if (f) fprs.add(f);
    relayClientRef.current?.presence([...fprs]);
  }, []);

  // ---------- 密钥管理 v2（PGP↔PQ 双向交叉签名 / 滚动 / 授权证书链与吊销） ----------

  const ensureMyBundlePgpSig = useCallback(
    async (
      id: Identity,
      meta: pqSession.PqPublicMeta,
      localKey?: Awaited<ReturnType<typeof pgp.decryptPrivateKeyLocal>>,
    ): Promise<{ cacheKey: string; sig: string }> => {
      const normFpr = normalizeFpr(id.fingerprint);
      const gen = meta.gen ?? 1;
      const cacheKey = `${normFpr}:${meta.edPk}:${meta.mldsaPk}:${meta.kemPk}:${meta.xPk}:${gen}`;
      if (bundlePgpSigRef.current?.cacheKey === cacheKey) {
        return bundlePgpSigRef.current;
      }
      const payload = bundlePgpBindingPayload({
        v: 2,
        pgpFpr: normFpr,
        edPk: meta.edPk,
        mldsaPk: meta.mldsaPk,
        kemPk: meta.kemPk,
        xPk: meta.xPk,
        gen,
      });
      const sig = localKey
        ? await pgp.signDetachedB64WithKey(payload, localKey)
        : await pgp.signDetachedB64(payload);
      const res = { cacheKey, sig };
      if (!localKey) {
        bundlePgpSigRef.current = res;
      }
      return res;
    },
    [],
  );

  const refreshMyBundle = useCallback(
    async (
      pqHandle: pqSession.LocalPqHandle | null = null,
      overrides?: {
        id?: Identity;
        meta?: pqSession.PqPublicMeta;
        certs?: Cert[];
        revocations?: Revocation[];
        pgpSig?: { cacheKey: string; sig: string } | null;
      },
    ): Promise<BundleV2> => {
      const id = overrides?.id ?? identityRef.current;
      const meta = overrides?.meta ?? (pqHandle ? pqHandle.meta : pqMetaRef.current);
      if (!id || !meta) throw new Error("PQ 密钥未就绪");
      const normFpr = normalizeFpr(id.fingerprint);
      const gen = meta.gen ?? 1;
      const cacheKey = `${normFpr}:${meta.edPk}:${meta.mldsaPk}:${meta.kemPk}:${meta.xPk}:${gen}`;
      const sigEntry = overrides?.pgpSig !== undefined ? overrides.pgpSig : bundlePgpSigRef.current;
      const pgpSig = sigEntry?.cacheKey === cacheKey ? sigEntry.sig : undefined;
      // P1-19: 去重压缩证书与吊销记录（保留同一主体+组织最新记录，避免密钥束无限膨胀超过 64 KiB）
      const certMap = new Map<string, Cert>();
      for (const c of overrides?.certs ?? myCertsRef.current) {
        const key = `${normalizeFpr(c.subject)}:${c.org}:${c.role}`;
        const prev = certMap.get(key);
        if (!prev || c.notBefore >= prev.notBefore) certMap.set(key, c);
      }
      const revMap = new Map<string, Revocation>();
      for (const r of overrides?.revocations ?? myRevocationsRef.current) {
        const key = `${normalizeFpr(r.subject)}:${normalizeFpr(r.by)}`;
        const prev = revMap.get(key);
        if (!prev || r.at >= prev.at) revMap.set(key, r);
      }
      const bundle = await pqSession.buildBundleWithSession(pqHandle, {
        pgpPublic: id.publicKey,
        pgpFpr: normFpr,
        pgpSig,
        gen,
        certs: [...certMap.values()],
        revocations: [...revMap.values()],
      });
      if (!pqHandle) {
        myBundleRef.current = bundle;
      }
      return bundle;
    },
    [],
  );

  const buildMyBundle = useCallback((): BundleV2 => {
    if (!myBundleRef.current || !pqMetaRef.current || !identityRef.current) {
      throw new Error("PQ 密钥未就绪");
    }
    return myBundleRef.current;
  }, []);

  const buildKnownEntriesAndCerts = useCallback((): {
    entries: BundleLookupEntry[];
    certs: Cert[];
    revocations: Revocation[];
  } => {
    const entries: BundleLookupEntry[] = [];
    const certs: Cert[] = [...myCertsRef.current];
    const revocations: Revocation[] = [...myRevocationsRef.current];

    if (identityRef.current && myBundleRef.current) {
      entries.push({ fpr: normalizeFpr(identityRef.current.fingerprint), bundle: myBundleRef.current });
    }
    for (const c of contactsRef.current) {
      const b = parseContactBundle(c);
      if (b) {
        entries.push({ fpr: normalizeFpr(c.fingerprint), bundle: b });
        if (b.certs?.length) certs.push(...b.certs);
        if (b.revocations?.length) revocations.push(...b.revocations);
      }
    }
    return { entries, certs, revocations };
  }, []);

  const myOrgInfo = useCallback((): { ok: boolean; org?: string; role?: Cert["role"]; rootFpr?: string; reason?: string } => {
    if (!identityRef.current) return { ok: false, reason: "无身份" };
    const myFpr = normalizeFpr(identityRef.current.fingerprint);
    const { entries, certs } = buildKnownEntriesAndCerts();
    const lookup = makeBundleLookup(entries);
    const result = verifyChain(certs, myFpr, lookup);
    if (!result.ok) return { ok: false, reason: result.reason };
    return {
      ok: true,
      org: result.org ?? undefined,
      role: result.role ?? undefined,
      rootFpr: result.rootFpr ?? undefined,
    };
  }, [buildKnownEntriesAndCerts]);

  const contactSecurity = useCallback(
    (contactId: number) => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      const bundle = contact ? parseContactBundle(contact) : null;
      if (!contact || !bundle) {
        return { pqFpr: null, pqAnchor: null, legacy: true, chain: null, revoked: null };
      }
      const { entries, certs, revocations } = buildKnownEntriesAndCerts();
      const lookup = makeBundleLookup(entries);
      const normContactFpr = normalizeFpr(contact.fingerprint);
      const chain = verifyChain(certs, normContactFpr, lookup);
      const revHit = findActiveRevocation(revocations, normContactFpr, lookup, { certs });
      return {
        pqFpr: bundle.pqFpr,
        pqAnchor: pqIdentityAnchor(bundle),
        legacy: false,
        chain,
        revoked: revHit ? { by: revHit.by, reason: revHit.reason } : null,
      };
    },
    [buildKnownEntriesAndCerts],
  );

  /** 处理 PigeonSeal v2 消息：严格验双签、发送者一致性、上下文防跨房间重放、sbHash 与授权吊销/证书 */
  const openSealV2Message = useCallback(
    async (
      binary: Uint8Array,
      opts: {
        senderFpr?: string | null;
        groupId?: string | null;
        roomId?: string | null;
        expectedMsgId?: string;
        requireContext?: boolean;
      },
    ): Promise<{
      text: string;
      contact: Contact | null;
      signatureOk: boolean;
      verifiedSenderFpr: string | null;
      signedMsgId: string | null;
      sentAt: number;
    }> => {
      const startEpoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const isSealSessionCurrent = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      const seal = parseSeal(binary);
      const normSealFrom = normalizeFpr(seal.from);
      if (opts.senderFpr && normalizeFpr(opts.senderFpr) !== normSealFrom) {
        throw new Error("安全校验失败：内层签名发送者与传输层声明发送者不一致");
      }
      if (opts.groupId) {
        const g = groupsRef.current.find((x) => x.id === opts.groupId);
        if (g && !g.members.some((m) => normalizeFpr(m) === normSealFrom)) {
          throw new Error("安全校验失败：发送者不在该群聊成员名单内");
        }
      }

      const fromContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normSealFrom);
      const myFpr = normalizeFpr(identityRef.current!.fingerprint);

      if (!fromContact) {
        throw new MissingSenderKeyError("key", `未找到发送者 ${normSealFrom.slice(0, 8)} 的可信联系人公钥`);
      }
      const bundle = parseContactBundle(fromContact);
      if (!bundle) {
        throw new MissingSenderKeyError("bundle", `发送者 ${fromContact.name} 尚无有效的 v2 抗量子密钥束`);
      }

      // 密钥变更检测：若头部携带不同身份锚，告警且不接受滚动
      if (seal.sb && (seal.sb.mldsaPk !== bundle.mldsaPk || seal.sb.edPk !== bundle.edPk)) {
        toast("警告：该联系人的抗量子长期身份密钥与本地记录不符，已拒绝自动更新，请当面核验安全码！", "error");
      }

      const r = await pqSession.openSealV2WithActive(
        seal,
        myFpr,
        { edPk: bundle.edPk, mldsaPk: bundle.mldsaPk },
        {
          expectedFrom: opts.senderFpr ? normalizeFpr(opts.senderFpr) : normSealFrom,
          expectedRoomId: opts.requireContext && opts.roomId ? opts.roomId : undefined,
          expectedMsgId: opts.requireContext && opts.expectedMsgId ? opts.expectedMsgId : undefined,
          requireRecipients: Boolean(opts.requireContext),
          currentSenderBundleGen: bundle.gen ?? 1,
        },
      );

      if (!r.sigOk) {
        throw new Error("消息双签名验证失败（可能被篡改或伪造）");
      }
      if (!r.contextOk) {
        throw new Error("消息认证上下文不匹配（疑似跨房间重放或收件范围被改写）");
      }

      // 严格仅在 sigOk && contextOk && sbAuthentic 全部成立后才处理 sb 带来的状态副作用（P0-4）
      if (r.sbAuthentic && seal.sb) {
        const sb = seal.sb;
        contactBundleLastConfirmedAtRef.current.set(normSealFrom, Date.now());
        if (relayClientRef.current?.status === "online") {
          contactBundleRefreshedAtRef.current.set(normSealFrom, {
            client: relayClientRef.current,
            connGen: relayClientRef.current.getConnectionGen(),
            at: Date.now(),
            ok: true,
          });
        }
        // 1. 封装钥滚动传播（R6-P1-01: 严格在指纹锁 + 时钟锁内重读最新联系人行，仅合并 publicKey，绝不覆盖并发修改的 name/verified 或复活已删联系人）
        if (r.bundleUpdated) {
          const check = await verifyBundleIntegrity(sb, {
            expectedFpr: normSealFrom,
            requirePgpSig: Boolean(bundle.pgpSig),
          });
          if (check.ok && isSealSessionCurrent()) {
            const updatedKey = JSON.stringify(sb);
            let bundleRolled = false;
            await withContactFprLock(normSealFrom, async () => {
              await withContactClockWriteLock(async () => {
                if (!isSealSessionCurrent()) return;
                const freshList = await tauri.contactsList();
                if (!isSealSessionCurrent()) return;
                const latest = freshList.find((x) => normalizeFpr(x.fingerprint) === normSealFrom);
                if (!latest) return;
                const latestBundle = parseContactBundle(latest);
                if (latestBundle) {
                  if (pqIdentityAnchor(latestBundle) !== pqIdentityAnchor(sb)) return;
                  if ((sb.gen ?? 1) <= (latestBundle.gen ?? 1)) return;
                  const curRevs = latestBundle.revocations ?? [];
                  const incRevSet = new Set((sb.revocations ?? []).map((rev) => canonicalJson(rev)));
                  if (!curRevs.every((rev) => incRevSet.has(canonicalJson(rev)))) return;
                }
                if (latest.publicKey === updatedKey) return;
                const updated = await tauri.contactUpdate(
                  { ...latest, publicKey: updatedKey },
                  wsEpoch || undefined,
                  writeToken ?? undefined,
                );
                if (!isSealSessionCurrent()) return;
                contactClockVersionRef.current += 1;
                contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
                setContacts(contactsRef.current);
                bundleRolled = true;
              });
            });
            if (bundleRolled) {
              toast("联系人封装钥已安全滚动（身份锚未变，已自动接受）", "info");
            }
          }
        }

        // 2. 组织证书送达：严格验证整条证书链与签发者权限后再合入
        if (sb.certs?.length) {
          const myFpr = normalizeFpr(identityRef.current!.fingerprint);
          const { entries, certs: knownCerts } = buildKnownEntriesAndCerts();
          const lookup = makeBundleLookup([...entries, { fpr: normSealFrom, bundle: sb }]);
          const mergedPool = [...knownCerts, ...sb.certs];
          const myExistingOrg = myOrgInfo();
          const trustedRoots = myExistingOrg.ok && myExistingOrg.rootFpr ? new Set([myExistingOrg.rootFpr]) : undefined;
          const chainCheck = verifyChain(mergedPool, myFpr, lookup, Date.now(), trustedRoots ? { trustedRoots } : undefined);
          if (chainCheck.ok) {
            const knownSet = new Set(myCertsRef.current.map((c) => canonicalJson(c)));
            const fresh = sb.certs.filter((c) => !knownSet.has(canonicalJson(c)));
            if (fresh.length) {
              const nextCerts = [...myCertsRef.current, ...fresh];
              myCertsRef.current = nextCerts;
              setMyCerts(nextCerts);
              await tauri.settingsSet("myCerts", JSON.stringify(nextCerts));
              toast(`收到已验证的组织证书：${chainCheck.org} · ${chainCheck.role}`, "success");
            }
          }
        }

        // 3. 吊销声明送达：严格校验签名 + 签发者同组织上级权限（或本人自吊销），未授权声明零写入（P0-4）
        if (sb.revocations?.length) {
          const myFpr = normalizeFpr(identityRef.current!.fingerprint);
          const currentIdentity = identityRef.current;
          if (currentIdentity && !currentIdentity.revokedAt) {
            const { entries, certs: knownCerts } = buildKnownEntriesAndCerts();
            const lookup = makeBundleLookup([...entries, { fpr: normSealFrom, bundle: sb }]);
            const myExistingOrg = myOrgInfo();
            const trustedRoots = myExistingOrg.ok && myExistingOrg.rootFpr ? new Set([myExistingOrg.rootFpr]) : undefined;
            const validSelfRev = findActiveRevocation(sb.revocations, myFpr, lookup, {
              certs: knownCerts,
              trustedRoots,
            });
            if (validSelfRev) {
              const saved = await tauri.identitySave({ ...currentIdentity, revokedAt: Date.now() });
              identityRef.current = saved;
              setIdentity(saved);
              toast(`收到来自已授权上级的有效吊销声明（原因：${validSelfRev.reason || "未注明"}），发送已禁用`, "error");
            }
          }
        }
      }

      const latestReturnContact =
        contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === normSealFrom) ?? fromContact;
      return {
        text: r.text,
        contact: latestReturnContact,
        signatureOk: true,
        verifiedSenderFpr: normSealFrom,
        signedMsgId: r.ctx?.msgId ?? null,
        sentAt: r.ts,
      };
    },
    [
      buildKnownEntriesAndCerts,
      isLocalCryptoReady,
      myOrgInfo,
      toast,
      withContactClockWriteLock,
      withContactFprLock,
    ],
  );

  // ---------- 联系人 ----------

  const addContactFromKey = useCallback(
    async (
      material: string,
      name?: string,
      opts?: {
        expectedFpr?: string;
        requirePgpSig?: boolean;
        skipPendingDrain?: boolean;
        skipSync?: boolean;
        skipIfDeletedAtOrAfter?: number;
        sessionGuard?: { isCurrent: () => boolean; wsEpoch?: string; writeToken?: number | null };
      },
    ) => {
      const callEpoch = sessionEpochRef.current;
      const callWriteToken =
        opts?.sessionGuard?.writeToken !== undefined ? opts.sessionGuard.writeToken : activeWriteTokenRef.current;
      const callWsEpoch = opts?.sessionGuard?.wsEpoch ?? workspaceEpochRef.current;
      const isCallCurrent = () => {
        if (opts?.sessionGuard) return opts.sessionGuard.isCurrent();
        return (
          sessionEpochRef.current === callEpoch &&
          activeWriteTokenRef.current === callWriteToken &&
          unlockedRef.current &&
          isLocalCryptoReady()
        );
      };
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");

      const inspection = inspectKeyMaterial(material);
      if (inspection.kind === "empty") throw new Error("请提供联系人公钥或密钥束");
      if (inspection.kind === "invalid") throw new Error(inspection.reason);

      let fingerprint: string;
      let storedKey: string;
      let displayName: string;

      if (inspection.kind === "bundle-v2") {
        const res = await verifyBundleIntegrity(inspection.bundle, {
          expectedFpr: opts?.expectedFpr,
          requirePgpSig: opts?.requirePgpSig ?? true,
        });
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        if (!res.ok || !res.pgpFpr) {
          throw new Error(res.reason ?? "密钥束完整性校验失败");
        }
        const info = await pgp.inspectPublicKey(inspection.bundle.pgp);
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        fingerprint = res.pgpFpr;
        storedKey = material.trim();
        displayName = info.name || info.keyId;
      } else {
        const info = await pgp.inspectPublicKey(inspection.pgpArmor);
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        const normFpr = normalizeFpr(info.fingerprint);
        if (opts?.expectedFpr && normalizeFpr(opts.expectedFpr) !== normFpr) {
          throw new Error("公钥派生指纹与预期指纹不匹配");
        }
        fingerprint = normFpr;
        storedKey = inspection.pgpArmor;
        displayName = info.name || info.keyId;
      }

      // P1-07 & P1-09: 首 await 前同步获取按指纹互斥锁，每次 await 后与写库提交边界复核活跃会话
      return withContactFprLock(fingerprint, async () => {
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        const fresh = await tauri.contactsList();
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        const dup = fresh.find((c) => normalizeFpr(c.fingerprint) === fingerprint);
        if (dup) {
          contactsRef.current = fresh;
          setContacts(fresh);
          const dupBundle = parseContactBundle(dup);
          const incomingInsp = inspectKeyMaterial(storedKey);
          if (
            dupBundle &&
            incomingInsp.kind === "bundle-v2" &&
            dupBundle.kemPk === incomingInsp.bundle.kemPk &&
            dupBundle.xPk === incomingInsp.bundle.xPk
          ) {
            contactBundleLastConfirmedAtRef.current.set(fingerprint, Date.now());
          }
          if (!opts?.skipPendingDrain) drainPendingRelayMessages({ senderFpr: fingerprint });
          return dup;
        }
        const shouldCommitClock =
          !opts?.skipSync &&
          normalizeFpr(identityRef.current?.fingerprint) !== fingerprint &&
          isLocalCryptoReady();
        let contact: Contact;
        let updatedAt: number | null = null;
        if (shouldCommitClock) {
          const committed = await withContactClockWriteLock(async () => {
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
            const prev = contactSyncClockRef.current.get(fingerprint);
            // R7-P1-01: 自动导入路径在持有指纹锁与时钟锁时发现端点创建后（含并发期间）的本地删除墓碑，立即跳过而不复活联系人或覆写墓碑
            if (
              opts?.skipIfDeletedAtOrAfter !== undefined &&
              prev?.deletedAt !== undefined &&
              prev.deletedAt >= opts.skipIfDeletedAtOrAfter
            ) {
              throw new ContactTombstonedSkipError();
            }
            const prevTs = prev ? Math.max(prev.lastUpdatedAt, prev.deletedAt ?? 0) : 0;
            const nextTs = nextMonotonicTimestamp(prevTs);
            const candidateClock = new Map(contactSyncClockRef.current);
            candidateClock.set(fingerprint, { lastUpdatedAt: nextTs });
            const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
              startEpoch: callEpoch,
              wsEpoch: callWsEpoch,
              writeToken: callWriteToken,
            });
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
            const created = await tauri.contactAdd(
              {
                name: name?.trim() || displayName,
                publicKey: storedKey,
                fingerprint,
                verified: false,
                createdAt: Date.now(),
              },
              callWsEpoch || undefined,
              callWriteToken ?? undefined,
              clockEntry,
            );
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
            setContactSyncClockMap(candidateClock);
            return { created, nextTs };
          });
          contact = committed.created;
          updatedAt = committed.nextTs;
        } else if (opts?.skipIfDeletedAtOrAfter !== undefined) {
          contact = await withContactClockWriteLock(async () => {
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
            const prev = contactSyncClockRef.current.get(fingerprint);
            if (prev?.deletedAt !== undefined && prev.deletedAt >= opts.skipIfDeletedAtOrAfter!) {
              throw new ContactTombstonedSkipError();
            }
            const created = await tauri.contactAdd(
              {
                name: name?.trim() || displayName,
                publicKey: storedKey,
                fingerprint,
                verified: false,
                createdAt: Date.now(),
              },
              callWsEpoch || undefined,
              callWriteToken ?? undefined,
            );
            contactClockVersionRef.current += 1;
            return created;
          });
        } else {
          contact = await tauri.contactAdd(
            {
              name: name?.trim() || displayName,
              publicKey: storedKey,
              fingerprint,
              verified: false,
              createdAt: Date.now(),
            },
            callWsEpoch || undefined,
            callWriteToken ?? undefined,
          );
          contactClockVersionRef.current += 1;
        }
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消添加联系人");
        if (parseContactBundle(contact)) {
          contactBundleLastConfirmedAtRef.current.set(fingerprint, Date.now());
        }
        contactsRef.current = [...contactsRef.current.filter((x) => x.id !== contact.id), contact];
        setContacts(contactsRef.current);
        setMessages((m) => ({ ...m, [String(contact.id)]: m[String(contact.id)] ?? [] }));
        toast(`已添加联系人「${contact.name}」`, "success");
        refreshPresence();
        if (updatedAt !== null && deviceIdRef.current) {
          void emitSelfSyncPayload({
            v: 1,
            kind: "pigeon-sync-contact",
            originDeviceId: deviceIdRef.current,
            action: "upsert",
            fingerprint,
            name: contact.name,
            publicKey: storedKey,
            verified: contact.verified,
            createdAt: contact.createdAt,
            updatedAt,
          });
        }
        if (!opts?.skipPendingDrain) {
          drainPendingRelayMessages({ senderFpr: fingerprint });
          drainPendingSyncMessages({ peerFpr: fingerprint });
        }
        return contact;
      });
    },
    [
      buildEncryptedContactClockEntry,
      drainPendingRelayMessages,
      drainPendingSyncMessages,
      emitSelfSyncPayload,
      isLocalCryptoReady,
      refreshPresence,
      toast,
      withContactClockWriteLock,
      withContactFprLock,
    ],
  );

  /** I-1 / I-1a: 校验并合并中继返回的联系人密钥材料，严格区分升级/最新/服务端滞后/缺失抗量子束/校验拒绝，绝不把非法或伪造响应标为有效缓存 */
  const mergeVerifiedRelayBundleForContact = useCallback(
    async (
      normFpr: string,
      rawMaterial: string,
      guard: {
        isCurrent: () => boolean;
        startEpoch: number;
        wsEpoch: string;
        writeToken: number | null;
      },
    ): Promise<"upgraded" | "up_to_date" | "stale_server" | "missing_bundle" | "rejected" | "session_changed"> => {
      if (!guard.isCurrent()) return "session_changed";
      const trimmed = rawMaterial.trim();
      if (!normFpr || !trimmed) return "rejected";
      const existing = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFpr);
      if (!existing) return "rejected";
      const insp = inspectKeyMaterial(trimmed);
      const existingBundle = parseContactBundle(existing);

      if (existingBundle) {
        if (insp.kind === "pgp-v1") {
          const info = await pgp.inspectPublicKey(insp.pgpArmor).catch(() => null);
          if (!guard.isCurrent()) return "session_changed";
          if (!info || normalizeFpr(info.fingerprint) !== normFpr) return "rejected";
          return "missing_bundle";
        }
        if (insp.kind !== "bundle-v2") return "rejected";
        if (pqIdentityAnchor(existingBundle) !== pqIdentityAnchor(insp.bundle)) {
          return "rejected";
        }
        const check = await verifyBundleIntegrity(insp.bundle, {
          expectedFpr: normFpr,
          requirePgpSig: Boolean(existingBundle.pgpSig),
        });
        if (!guard.isCurrent()) return "session_changed";
        if (!check.ok) return "rejected";
        const incGen = insp.bundle.gen ?? 1;
        const curGen = existingBundle.gen ?? 1;
        if (incGen < curGen) {
          return "stale_server";
        }
        if (incGen === curGen) {
          if (insp.bundle.kemPk !== existingBundle.kemPk || insp.bundle.xPk !== existingBundle.xPk) {
            return "rejected";
          }
          contactBundleLastConfirmedAtRef.current.set(normFpr, Date.now());
          return "up_to_date";
        }
        // incGen > curGen: 校验吊销声明单调不丢失
        const preRevs = existingBundle.revocations ?? [];
        const preIncSet = new Set((insp.bundle.revocations ?? []).map((rev) => canonicalJson(rev)));
        if (!preRevs.every((rev) => preIncSet.has(canonicalJson(rev)))) {
          return "rejected";
        }
      } else {
        if (insp.kind === "pgp-v1") {
          const info = await pgp.inspectPublicKey(insp.pgpArmor).catch(() => null);
          if (!guard.isCurrent()) return "session_changed";
          if (!info || normalizeFpr(info.fingerprint) !== normFpr) return "rejected";
          return "up_to_date";
        }
        if (insp.kind !== "bundle-v2") return "rejected";
        const check = await verifyBundleIntegrity(insp.bundle, {
          expectedFpr: normFpr,
          requirePgpSig: true,
        });
        if (!guard.isCurrent()) return "session_changed";
        if (!check.ok) return "rejected";
      }

      const outcome = await withContactFprLock(normFpr, async () =>
        withContactClockWriteLock(
          async (): Promise<"upgraded" | "up_to_date" | "stale_server" | "rejected" | "session_changed"> => {
            if (!guard.isCurrent()) return "session_changed";
            const freshList = await tauri.contactsList();
            if (!guard.isCurrent()) return "session_changed";
            const cur = freshList.find((x) => normalizeFpr(x.fingerprint) === normFpr);
            if (!cur) return "rejected";
            const curBundle = parseContactBundle(cur);
            let nextPublicKey = trimmed;
            let nextVerified = cur.verified;
            if (curBundle) {
              if (pqIdentityAnchor(curBundle) !== pqIdentityAnchor(insp.bundle)) return "rejected";
              const incGen = insp.bundle.gen ?? 1;
              const latestGen = curBundle.gen ?? 1;
              if (incGen < latestGen) return "stale_server";
              if (incGen === latestGen) {
                if (insp.bundle.kemPk !== curBundle.kemPk || insp.bundle.xPk !== curBundle.xPk) {
                  return "rejected";
                }
                return "up_to_date";
              }
              const curRevs = curBundle.revocations ?? [];
              const incRevSet = new Set((insp.bundle.revocations ?? []).map((rev) => canonicalJson(rev)));
              if (!curRevs.every((rev) => incRevSet.has(canonicalJson(rev)))) return "rejected";
              nextPublicKey = JSON.stringify(insp.bundle);
            } else {
              // 经典 PGP 联系人升级为 PQ 密钥束时，安全码由 v1 升级为 v2，重置 verified 等待核验
              nextVerified = false;
            }
            if (cur.publicKey === nextPublicKey && cur.verified === nextVerified) {
              return "up_to_date";
            }
            const updated = await withSameSessionEpochRetry(
              guard.startEpoch,
              guard.writeToken,
              guard.wsEpoch,
              (ep) => tauri.contactUpdate({ ...cur, publicKey: nextPublicKey, verified: nextVerified }, ep, guard.writeToken ?? undefined),
            );
            if (!guard.isCurrent()) return "session_changed";
            contactClockVersionRef.current += 1;
            contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
            setContacts(contactsRef.current);
            return "upgraded";
          },
        ),
      );
      if (outcome === "upgraded" || outcome === "up_to_date") {
        contactBundleLastConfirmedAtRef.current.set(normFpr, Date.now());
      }
      return outcome;
    },
    [withContactClockWriteLock, withContactFprLock, withSameSessionEpochRetry],
  );

  /** I-1 / I-1a: 经私人中继发送私聊/群聊/文件前，核验并合并久未刷新的联系人更新代次密钥束；仅在校验通过后写入成功 TTL，对篡改/换锚响应及已超过最小宽限期(24h)且无法确认刷新的旧 PQ 束 fail-closed 中止发送 */
  const ensureFreshContactBundlesForRelaySend = useCallback(
    async (targetFprs: string[], explicitClient?: RelayClient | null): Promise<void> => {
      const client = explicitClient ?? relayClientRef.current;
      if (!client || client.status !== "online" || !unlockedRef.current || !isLocalCryptoReady()) return;
      const startEpoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const connGen = client.getConnectionGen();
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      const CONTACT_BUNDLE_FRESH_TTL_MS = 5 * 60_000;
      const CONTACT_BUNDLE_TIMEOUT_COOLDOWN_MS = 15_000;
      const MIN_WFS_GRACE_WINDOW_MS = 86_400_000; // 最小可配宽限期 1 天：低于此时长不因网络抖动误杀新加联系人，达到/超过时严格 fail-closed
      const PRE_SEND_KEY_LOOKUP_TIMEOUT_MS = 1000;
      const now = Date.now();
      const staleFprs: string[] = [];
      for (const raw of targetFprs) {
        const norm = normalizeFpr(raw);
        if (!norm || norm === myFpr || staleFprs.includes(norm)) continue;
        const contact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === norm);
        if (!contact) continue;
        const isPqContact = Boolean(parseContactBundle(contact));
        const lastConfirmedAt = Math.max(
          contact.createdAt || 0,
          contactBundleLastConfirmedAtRef.current.get(norm) || 0,
        );
        const potentiallyExpired = isPqContact && (lastConfirmedAt <= 0 || now - lastConfirmedAt >= MIN_WFS_GRACE_WINDOW_MS);
        const cached = contactBundleRefreshedAtRef.current.get(norm);
        if (
          cached &&
          cached.client === client &&
          cached.connGen === connGen &&
          (cached.ok
            ? now - cached.at < CONTACT_BUNDLE_FRESH_TTL_MS
            : !potentiallyExpired && now - cached.at < CONTACT_BUNDLE_TIMEOUT_COOLDOWN_MS)
        ) {
          continue;
        }
        staleFprs.push(norm);
      }
      if (staleFprs.length === 0) return;

      const isRefreshCurrent = () =>
        relayClientRef.current === client &&
        client.getConnectionGen() === connGen &&
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();

      await Promise.all(
        staleFprs.map((norm) => {
          const dedupeKey = `${connGen}:${norm}`;
          const inflight = inFlightPreSendBundleRefreshRef.current.get(dedupeKey);
          if (inflight) return inflight;
          let job!: Promise<void>;
          job = (async () => {
            try {
              // I-4: 配合 RelayClient 每连接限速队列，遇中继 rate_limited 时退避重试（最多 3 次），保留超宽限期 fail-closed
              let lookup!: Awaited<ReturnType<RelayClient["keyLookupOnceDetailed"]>>;
              const MAX_RATE_LIMIT_RETRIES = 3;
              for (let attempt = 0; attempt <= MAX_RATE_LIMIT_RETRIES; attempt += 1) {
                lookup = await client.keyLookupOnceDetailed(norm, PRE_SEND_KEY_LOOKUP_TIMEOUT_MS);
                if (!isRefreshCurrent()) {
                  throw new Error("中继连接已切换或断开，请重试发送");
                }
                if (lookup.status !== "rate_limited") break;
                if (attempt >= MAX_RATE_LIMIT_RETRIES) break;
                await new Promise<void>((r) => setTimeout(r, 1150 + attempt * 250));
                if (!isRefreshCurrent()) {
                  throw new Error("中继连接已切换或断开，请重试发送");
                }
              }
              const contact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === norm);
              if (!contact) return;
              const contactName = contact.name || norm.slice(0, 8);
              const isPqContact = Boolean(parseContactBundle(contact));
              const lastConfirmedAt = Math.max(
                contact.createdAt || 0,
                contactBundleLastConfirmedAtRef.current.get(norm) || 0,
              );
              const potentiallyExpired =
                isPqContact && (lastConfirmedAt <= 0 || Date.now() - lastConfirmedAt >= MIN_WFS_GRACE_WINDOW_MS);

              if (lookup.status === "offline") {
                throw new Error("中继连接已切换或断开，请重试发送");
              }
              if (lookup.status === "found") {
                const mergeRes = await mergeVerifiedRelayBundleForContact(norm, lookup.material, {
                  isCurrent: isRefreshCurrent,
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
                if (mergeRes === "session_changed" || !isRefreshCurrent()) {
                  throw new Error("中继连接已切换或断开，请重试发送");
                }
                if (mergeRes === "rejected") {
                  contactBundleRefreshedAtRef.current.delete(norm);
                  throw new Error(
                    `中继返回的联系人「${contactName}」密钥束校验失败（疑似被篡改、降级或身份已变更），已中止发送`,
                  );
                }
                if (mergeRes === "missing_bundle" || mergeRes === "stale_server") {
                  contactBundleRefreshedAtRef.current.delete(norm);
                  if (potentiallyExpired) {
                    const reason =
                      mergeRes === "stale_server"
                        ? "中继返回了低于本地记录的旧代次密钥束"
                        : "服务端未返回抗量子束";
                    throw new Error(
                      `无法从中继确认联系人「${contactName}」的最新抗量子密钥束（${reason}），旧封装预钥可能已过期，已中止发送`,
                    );
                  }
                  return;
                }
                // 仅在密码学校验通过且确认不落后于本地代次（upgraded / up_to_date）后写入成功缓存 TTL
                contactBundleRefreshedAtRef.current.set(norm, {
                  client,
                  connGen,
                  at: Date.now(),
                  ok: true,
                });
                return;
              }

              // timeout / rate_limited / not_found：严禁写入 ok: true 缓存；若联系人旧 PQ 密钥束已超最小宽限期（≥24h），fail-closed 中止发送！
              if (potentiallyExpired) {
                contactBundleRefreshedAtRef.current.delete(norm);
                const reason =
                  lookup.status === "rate_limited"
                    ? "中继限流繁忙"
                    : lookup.status === "timeout"
                      ? "查询超时"
                      : "中继未返回记录";
                throw new Error(
                  `无法从中继确认联系人「${contactName}」的最新抗量子密钥束（${reason}），旧封装预钥可能已过宽限期，已中止发送，请稍后重试`,
                );
              }
              if (lookup.status === "timeout" || lookup.status === "rate_limited") {
                contactBundleRefreshedAtRef.current.set(norm, {
                  client,
                  connGen,
                  at: Date.now(),
                  ok: false,
                });
              }
            } finally {
              if (inFlightPreSendBundleRefreshRef.current.get(dedupeKey) === job) {
                inFlightPreSendBundleRefreshRef.current.delete(dedupeKey);
              }
            }
          })();
          inFlightPreSendBundleRefreshRef.current.set(dedupeKey, job);
          return job;
        }),
      );
    },
    [isLocalCryptoReady, mergeVerifiedRelayBundleForContact],
  );

  const handleKeyLookupResult = useCallback(
    async (
      fpr: string,
      publicKey: string | null,
      bundle?: string | null,
      lookupCtx?: { client: RelayClient; connGen: number; startEpoch: number; writeToken: number | null },
      handledByWaiter = false,
    ) => {
      const norm = normalizeFpr(fpr);
      if (!norm) return;
      const startEpoch = lookupCtx ? lookupCtx.startEpoch : sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = lookupCtx ? lookupCtx.writeToken : activeWriteTokenRef.current;
      const isLookupSessionCurrent = () =>
        !lookupCtx ||
        (relayClientRef.current === lookupCtx.client &&
          lookupCtx.client.getConnectionGen() === lookupCtx.connGen &&
          sessionEpochRef.current === lookupCtx.startEpoch &&
          activeWriteTokenRef.current === lookupCtx.writeToken &&
          unlockedRef.current &&
          isLocalCryptoReady());
      if (lookupCtx) {
        inFlightKeyLookupsRef.current.delete(`${lookupCtx.connGen}:${norm}`);
      } else {
        for (const key of [...inFlightKeyLookupsRef.current]) {
          if (key.endsWith(`:${norm}`)) inFlightKeyLookupsRef.current.delete(key);
        }
      }
      if (!isLookupSessionCurrent()) return;
      // I-3: 若该帧由 keyLookupOnce 等待者独占处理（如邀请人 expectedBundleHash 防篡改核验），
      // 仅清理并发 inFlightKeyLookupsRef 防止消息重放卡死，严禁穿透执行自动加人或升级。
      if (handledByWaiter) return;

      const material = bundle?.trim() || publicKey;
      if (material) {
        const existing = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === norm);
        if (existing) {
          // P1-15 & P1-07 & P1-09 & I-1/I-1a: 仅在验签、同锚与单调规则全部通过后才合并并写入成功缓存
          const mergeRes = await mergeVerifiedRelayBundleForContact(norm, material, {
            isCurrent: isLookupSessionCurrent,
            startEpoch,
            wsEpoch,
            writeToken,
          });
          if (
            lookupCtx &&
            isLookupSessionCurrent() &&
            (mergeRes === "upgraded" || mergeRes === "up_to_date")
          ) {
            contactBundleRefreshedAtRef.current.set(norm, {
              client: lookupCtx.client,
              connGen: lookupCtx.connGen,
              at: Date.now(),
              ok: true,
            });
          }
        } else {
          try {
            const contact = await addContactFromKey(material, undefined, {
              expectedFpr: norm,
              requirePgpSig: Boolean(bundle?.trim()),
              skipPendingDrain: true,
              skipSync: true,
              sessionGuard: {
                isCurrent: isLookupSessionCurrent,
                wsEpoch,
                writeToken,
              },
            });
            if (!isLookupSessionCurrent()) return;
            contactBundleLastConfirmedAtRef.current.set(norm, Date.now());
            if (lookupCtx) {
              contactBundleRefreshedAtRef.current.set(norm, {
                client: lookupCtx.client,
                connGen: lookupCtx.connGen,
                at: Date.now(),
                ok: true,
              });
            }
            refreshPresence([contact.fingerprint ?? ""]);
          } catch {
            /* 拒绝无效、会话中止或指纹不匹配的服务器公钥 */
          }
        }
      }

      if (!isLookupSessionCurrent()) return;
      const resolvedContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === norm);
      if (resolvedContact) {
        drainPendingSyncMessages({ peerFpr: norm });
      }
      const hasBundle = Boolean(resolvedContact && parseContactBundle(resolvedContact));
      const waitingForSender = pendingRelayMessagesRef.current.filter(
        (e) =>
          e.from === norm &&
          (!lookupCtx || (e.client === lookupCtx.client && e.connGen === lookupCtx.connGen)),
      );
      if (waitingForSender.length === 0) return;

      const unsatisfiable: PendingRelayIncomingMessage[] = [];
      let hasReady = false;
      for (const e of waitingForSender) {
        if (!resolvedContact || (e.needsBundle && !hasBundle)) {
          unsatisfiable.push(e);
        } else {
          hasReady = true;
        }
      }
      if (unsatisfiable.length > 0) {
        const dropSet = new Set(unsatisfiable);
        pendingRelayMessagesRef.current = pendingRelayMessagesRef.current.filter((e) => !dropSet.has(e));
        const needsBundle = unsatisfiable.some((e) => e.needsBundle);
        toast(
          `收到来自 ${norm.slice(0, 8)} 的中继消息，但未获取到有效的验证${needsBundle ? "抗量子密钥束" : "公钥"}，消息暂留在中继队列`,
          "error",
        );
      }
      if (hasReady) {
        drainPendingRelayMessages({ senderFpr: norm });
      }
    },
    [
      addContactFromKey,
      drainPendingRelayMessages,
      drainPendingSyncMessages,
      isLocalCryptoReady,
      mergeVerifiedRelayBundleForContact,
      refreshPresence,
      toast,
    ],
  );

  const handleGroupState = useCallback(
    async (
      g: { groupId: string; name: string; creator: string; members: string[] },
      groupCtx?: { client: RelayClient; connGen: number; startEpoch: number; writeToken: number | null },
    ) => {
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = groupCtx ? groupCtx.writeToken : activeWriteTokenRef.current;
      const isGroupCtxCurrent = () =>
        !groupCtx ||
        (relayClientRef.current === groupCtx.client &&
          groupCtx.client.getConnectionGen() === groupCtx.connGen &&
          sessionEpochRef.current === groupCtx.startEpoch &&
          activeWriteTokenRef.current === groupCtx.writeToken &&
          unlockedRef.current &&
          isLocalCryptoReady());
      if (!isGroupCtxCurrent()) return;
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      if (!myFpr) return;
      const normMembers = g.members.map((m) => normalizeFpr(m));
      if (!normMembers.includes(myFpr)) {
        pendingRelayMessagesRef.current = pendingRelayMessagesRef.current.filter((e) => e.groupId !== g.groupId);
        const startEpoch = groupCtx ? groupCtx.startEpoch : sessionEpochRef.current;
        const { deleted } = await deleteGroupWithTombstones(g.groupId, {
          isGuardActive: isGroupCtxCurrent,
          startEpoch,
          wsEpoch: wsEpoch || undefined,
          writeToken: writeToken ?? null,
        });
        if (!deleted || !isGroupCtxCurrent()) return;
        setView((v) => (v && v.type === "group" && v.groupId === g.groupId ? null : v));
        toast(`已退出群组「${g.name}」`, "info");
        return;
      }
      const existing = groupsRef.current.find((x) => x.id === g.groupId);
      // P1-03: 收到实时权威 group_state，与群成员记录同事务原子置 membershipUnverified = false
      const saved = await tauri.groupUpsert(
        {
          id: g.groupId,
          name: g.name,
          creator: normalizeFpr(g.creator),
          members: normMembers,
          membershipUnverified: false,
          createdAt: existing?.createdAt ?? Date.now(),
        },
        wsEpoch || undefined,
        writeToken ?? undefined,
      );
      if (!isGroupCtxCurrent()) return;
      groupsRef.current = [...groupsRef.current.filter((x) => x.id !== g.groupId), saved];
      setGroups(groupsRef.current);
      syncUnverifiedGroupIdsFromGroups(groupsRef.current);
      if (!existing) {
        setMessages((m) => ({ ...m, [g.groupId]: m[g.groupId] ?? [] }));
        toast(`已加入群组「${g.name}」`, "success");
      }
      for (const fpr of normMembers) {
        if (fpr !== myFpr && !contactsRef.current.some((c) => normalizeFpr(c.fingerprint) === fpr)) {
          if (groupCtx) {
            requestRelayKeyLookupOnce(groupCtx.client, groupCtx.connGen, fpr);
          } else {
            relayClientRef.current?.keyLookup(fpr);
          }
        }
      }
      drainPendingRelayMessages({ groupId: g.groupId });
      drainPendingSyncMessages({ groupId: g.groupId });
    },
    [
      deleteGroupWithTombstones,
      drainPendingRelayMessages,
      drainPendingSyncMessages,
      isLocalCryptoReady,
      requestRelayKeyLookupOnce,
      syncUnverifiedGroupIdsFromGroups,
      toast,
    ],
  );

  // ---------- 接收与严格验签管线 ----------

  const updateFileTransfer = useCallback((fileId: string, patch: Partial<FileTransferState> & { initial?: FileTransferState }) => {
    setFileTransfers((prev) => {
      const cur = prev[fileId] ?? patch.initial;
      if (!cur) return prev;
      const { initial: _drop, ...rest } = patch;
      return { ...prev, [fileId]: { ...cur, ...rest } };
    });
  }, []);

  const persistIncomingTransfer = useCallback(
    async (
      state: {
        storageId: string;
        manifest: FileManifestPayload;
        senderFpr: string;
        receivedIndices: Set<number>;
        consumedOooStorageIds?: Set<string>;
        seenChunkKeys?: Set<string>;
        msgId: number;
        msgKey: string;
        contactId: number | null;
        groupId: string | null;
        sourceRelayUrl?: string;
      },
      status: string,
      verified: boolean,
      guard: { startEpoch: number; wsEpoch: string; writeToken?: number | null },
    ) => {
      // NEW-P0-02 & NEW8-P1-01: 锁定或会话切换后绝不明文回落，直接拒绝落盘并中止 ACK
      if (
        sessionEpochRef.current !== guard.startEpoch ||
        (guard.writeToken !== undefined && activeWriteTokenRef.current !== guard.writeToken) ||
        !isLocalCryptoReady()
      ) {
        throw new Error("会话已锁定，已拒绝写入文件传输日志");
      }
      if (tombstonedStorageIdsRef.current.has(state.storageId)) {
        throw new Error("该文件传输已取消或所属会话已删除");
      }
      const payloadJson = JSON.stringify({
        manifest: state.manifest,
        receivedIndices: [...state.receivedIndices],
        consumedOooStorageIds: [...(state.consumedOooStorageIds ?? [])],
        seenChunkKeys: [...(state.seenChunkKeys ?? [])],
        msgId: state.msgId,
        msgKey: state.msgKey,
        ...(state.sourceRelayUrl ? { sourceRelayUrl: state.sourceRelayUrl } : {}),
      });
      const encryptedPayload = await pqSession.encryptLocalStringWithSession(null, payloadJson, "file-transfer");
      if (
        sessionEpochRef.current !== guard.startEpoch ||
        (guard.writeToken !== undefined && activeWriteTokenRef.current !== guard.writeToken) ||
        !isLocalCryptoReady() ||
        tombstonedStorageIdsRef.current.has(state.storageId)
      ) {
        throw new Error("会话在加密文件传输日志期间已锁定，中止写入与 ACK");
      }
      const rec: PersistedFileTransfer = {
        storageId: state.storageId,
        fileId: state.manifest.fileId,
        senderFpr: state.senderFpr,
        direction: "in",
        contactId: state.contactId,
        groupId: state.groupId,
        status,
        verified,
        payload: encryptedPayload,
        updatedAt: Date.now(),
      };
      // P0-10 & NEW8-P1-01 & I-4: 不再吞掉日志写失败，绑定持久代次与活跃写会话令牌（同会话合法轮换/清理后自动跟随最新 epoch），确保持久化成功后再向服务端 ACK
      const writeToken = guard.writeToken !== undefined ? guard.writeToken : activeWriteTokenRef.current;
      await withSameSessionEpochRetry(guard.startEpoch, writeToken, guard.wsEpoch, (ep) =>
        tauri.fileTransferUpsert(rec, ep, guard.writeToken ?? undefined),
      );
      // NEW-P0-02 & NEW8-P1-01: upsert 异步返回后再次核对锁态与代次，防止写入期间触发 lock() 仍向下游更新 UI 或发送 ACK
      if (
        sessionEpochRef.current !== guard.startEpoch ||
        (guard.writeToken !== undefined && activeWriteTokenRef.current !== guard.writeToken) ||
        !isLocalCryptoReady() ||
        !unlockedRef.current ||
        tombstonedStorageIdsRef.current.has(state.storageId)
      ) {
        throw new Error("会话在写入文件传输日志期间已锁定，中止提交与 ACK");
      }
    },
    [isLocalCryptoReady, withSameSessionEpochRetry],
  );

  const verifyAssembledFileIntegrity = useCallback(
    async (
      storageId: string,
      expectedSize: number,
      expectedSha: string,
      expectedTotalChunks?: number,
      pqHandle: pqSession.LocalPqHandle | null = null,
    ): Promise<boolean> => {
      const info = await tauri.attachmentInfo(storageId);
      if (!info.exists) return false;
      const hasher = nobleSha256.create();
      let plainBytes = 0;

      // P2-07 & P0-10: 区分明确完整性损坏（LocalAttachmentIntegrityError -> false）与瞬时 I/O 错误（向上抛出，不误删已组装文件与日志）
      if (!inTauri() && typeof indexedDB !== "undefined") {
        try {
          const { iterateWebAttachmentChunks } = await import("./webDb");
          let seenPga2 = false;
          let seenFinal = false;
          let count = 0;
          const ok = await iterateWebAttachmentChunks(storageId, async (stored, idx, totalChunks) => {
            const detail = await pqSession.decryptLocalAttachmentChunkWithSession(pqHandle, storageId, idx, stored, {
              requireEncrypted: true,
              expectedTotalChunks: expectedTotalChunks ?? totalChunks,
            });
            if (detail.format === "pga2") {
              seenPga2 = true;
              if (detail.isFinal) seenFinal = true;
            }
            hasher.update(detail.plain);
            plainBytes += detail.plain.byteLength;
            count += 1;
          });
          if (!ok) return false;
          if (count === 0) return false;
          if (seenPga2 && !seenFinal) return false;
          if (expectedTotalChunks !== undefined && count !== expectedTotalChunks) return false;
          return plainBytes === expectedSize && toHex(hasher.digest()) === expectedSha.toLowerCase();
        } catch (err) {
          if (err instanceof LocalAttachmentIntegrityError || (err instanceof Error && err.name === "LocalAttachmentIntegrityError")) {
            return false;
          }
          throw err;
        }
      }

      try {
        await streamDecryptLocalAttachment(
          storageId,
          null,
          async (offset, length) => {
            const res = await tauri.attachmentReadChunk(storageId, offset, length);
            return {
              bytes: res.dataB64 ? unb64(res.dataB64) : new Uint8Array(0),
              totalSize: res.totalSize,
              eof: res.eof,
            };
          },
          (plain) => {
            hasher.update(plain);
            plainBytes += plain.byteLength;
          },
          {
            requireEncrypted: true,
            expectedPlainSize: expectedSize,
            expectedSha256: expectedSha,
            expectedTotalChunks,
            decryptFrame: (sid, idx, frameBytes, opts) =>
              pqSession.decryptLocalAttachmentChunkWithSession(pqHandle, sid, idx, frameBytes, opts),
          },
        );
      } catch (err) {
        if (err instanceof LocalAttachmentIntegrityError || (err instanceof Error && err.name === "LocalAttachmentIntegrityError")) {
          return false;
        }
        throw err;
      }
      return plainBytes === expectedSize && toHex(hasher.digest()) === expectedSha.toLowerCase();
    },
    [],
  );

  /**
   * NEW4-P1-01, NEW5-P0-01, NEW6-P0-01 & NEW6-P2-01:
   * 仅按 AEAD 密码学归属退休确属 manifest 的 OOO 缓冲分片与配额；
   * 若遇历史合并行（单条 ooo_<key> 内同时存有文件 A 与文件 B 的分片），绝不因共享 storageId 误删 B，
   * 必须先将所有幸存的兄弟分片分别持久化为独立行后再删除旧合并行！
   */
  const retireOwnedOooChunksForManifest = useCallback(
    async (params: {
      senderFpr: string;
      contactId: number | null;
      groupId: string | null;
      manifest: FileManifestPayload;
      wsEpoch: string;
      startEpoch?: number;
      writeToken?: number | null;
      consumedIds?: Set<string>;
    }) => {
      const { manifest, wsEpoch } = params;
      const isRetireSessionActive = () =>
        (params.startEpoch === undefined || sessionEpochRef.current === params.startEpoch) &&
        (params.writeToken === undefined || activeWriteTokenRef.current === params.writeToken) &&
        unlockedRef.current &&
        isLocalCryptoReady();
      if (!isRetireSessionActive()) return;
      const consumedIds = new Set<string>(params.consumedIds ?? []);
      const normSender = normalizeFpr(params.senderFpr);
      const convKey = params.groupId
        ? `g:${params.groupId}`
        : params.contactId != null
          ? `c:${params.contactId}`
          : `p:${normSender}`;
      const candidateOooKeys = new Set<string>([
        deriveLocalStorageId(normSender, manifest.fileId, { conversationKey: convKey }),
        deriveLocalStorageId(normSender, manifest.fileId, { conversationKey: `p:${normSender}` }),
        deriveLocalStorageId(normSender, manifest.fileId),
      ]);
      const isChunkOwnedByManifest = (ch: FileChunkPayload): boolean => {
        if (ch.totalChunks !== manifest.totalChunks || ch.idx < 0 || ch.idx >= manifest.totalChunks) {
          return false;
        }
        try {
          decryptFileChunk({
            fileKey: unb64(manifest.fileKeyB64),
            fileId: manifest.fileId,
            idx: ch.idx,
            totalChunks: manifest.totalChunks,
            fileSha256: manifest.sha256,
            nonceB64: ch.nonceB64,
            ctB64: ch.ctB64,
          });
          return true;
        } catch {
          return false;
        }
      };

      const oooIdsToDelete = new Set<string>();
      const protectedStorageIds = new Set<string>();

      for (const k of candidateOooKeys) {
        const entry = incomingOutOfOrderRef.current.get(k);
        if (!entry) continue;
        const touchedStorageIds = new Set<string>();
        // NEW6-P0-01: 严格逐片校验 AEAD 归属，绝不因 consumedIds 命中共享 storageId 而跳过同槽兄弟分片校验！
        for (const [chunkKey, item] of [...entry.chunks.entries()]) {
          if (isChunkOwnedByManifest(item.chunk)) {
            entry.chunks.delete(chunkKey);
            const estBytes = item.chunk.ctB64.length + item.chunk.nonceB64.length + 128;
            incomingOutOfOrderBytesRef.current = Math.max(0, incomingOutOfOrderBytesRef.current - estBytes);
            touchedStorageIds.add(item.storageId);
          }
        }
        for (const sid of touchedStorageIds) {
          const surviving = [...entry.chunks.entries()].filter(([, x]) => x.storageId === sid);
          if (surviving.length === 0) {
            oooIdsToDelete.add(sid);
          } else {
            // 历史合并行仍有不属于当前清单的兄弟分片：先为每条幸存分片落盘独立加密行，全部成功后才允许删除旧合并行
            let allRewritten = true;
            for (const [ck, item] of surviving) {
              if (!isRetireSessionActive()) return;
              const newSid = `ooo_${k}:${ck}`;
              try {
                await tauri.fileTransferUpsert(
                  {
                    storageId: newSid,
                    fileId: item.chunk.fileId,
                    senderFpr: entry.senderFpr,
                    direction: "in",
                    contactId: entry.contactId,
                    groupId: entry.groupId,
                    status: "pending-ooo",
                    verified: false,
                    payload: await pqSession.encryptLocalStringWithSession(
                      null,
                      JSON.stringify({ oooKey: k, chunk: item.chunk }),
                      "file-transfer",
                    ),
                    updatedAt: Date.now(),
                  },
                  wsEpoch || undefined,
                  params.writeToken ?? undefined,
                );
                item.storageId = newSid;
                protectedStorageIds.add(newSid);
              } catch {
                allRewritten = false;
                protectedStorageIds.add(sid);
              }
            }
            if (allRewritten && !protectedStorageIds.has(sid)) {
              oooIdsToDelete.add(sid);
            }
          }
        }
        if (entry.chunks.size === 0) {
          incomingOutOfOrderRef.current.delete(k);
        }
      }

      // 核查持久化 OOO 表：单分片且全归属当前清单则删除；历史合并行混有未归属分片则先独立重写未归属分片再删除旧行！
      if (!isRetireSessionActive()) return;
      const persistedById = new Map<string, PersistedFileTransfer>();
      try {
        const persistedList = await tauri.fileTransferList();
        if (!isRetireSessionActive()) return;
        for (const rec of persistedList) {
          persistedById.set(rec.storageId, rec);
          if (!rec.storageId.startsWith("ooo_")) continue;
          const rawKey = rec.storageId.slice(4).split(":")[0];
          if (!rawKey || !candidateOooKeys.has(rawKey)) continue;
          if (protectedStorageIds.has(rec.storageId)) continue;
          const stillReferencedInMem = (() => {
            const entry = incomingOutOfOrderRef.current.get(rawKey);
            return Boolean(entry && [...entry.chunks.values()].some((x) => x.storageId === rec.storageId));
          })();
          if (stillReferencedInMem) {
            protectedStorageIds.add(rec.storageId);
            continue;
          }
          try {
            const plain = await pqSession.decryptLocalStringWithSession(null, rec.payload, "file-transfer", {
              allowLegacyPlaintext: true,
            });
            const oooData = JSON.parse(plain) as { oooKey?: string; chunk?: FileChunkPayload; chunks?: FileChunkPayload[] };
            const chunks: FileChunkPayload[] = [];
            if (oooData?.chunk) chunks.push(oooData.chunk);
            if (Array.isArray(oooData?.chunks)) chunks.push(...oooData.chunks);
            if (chunks.length === 0) continue;
            const owned: FileChunkPayload[] = [];
            const unowned: FileChunkPayload[] = [];
            for (const c of chunks) {
              if (isChunkOwnedByManifest(c)) owned.push(c);
              else unowned.push(c);
            }
            if (unowned.length === 0) {
              oooIdsToDelete.add(rec.storageId);
            } else if (owned.length > 0) {
              // 混合持久化行：先持久化所有 unowned 独立行，再删旧合并行
              const targetKey = oooData?.oooKey || rawKey;
              let allSaved = true;
                for (const uc of unowned) {
                  if (!isRetireSessionActive()) return;
                  const ck = makeOooChunkKey(uc);
                  const newSid = `ooo_${targetKey}:${ck}`;
                  try {
                    await tauri.fileTransferUpsert(
                      {
                        storageId: newSid,
                        fileId: uc.fileId,
                        senderFpr: normalizeFpr(rec.senderFpr),
                        direction: "in",
                        contactId: rec.contactId,
                        groupId: rec.groupId,
                        status: "pending-ooo",
                        verified: false,
                        payload: await pqSession.encryptLocalStringWithSession(
                          null,
                          JSON.stringify({ oooKey: targetKey, chunk: uc }),
                          "file-transfer",
                        ),
                        updatedAt: Date.now(),
                      },
                      wsEpoch || undefined,
                      params.writeToken ?? undefined,
                    );
                    protectedStorageIds.add(newSid);
                  } catch {
                    allSaved = false;
                    protectedStorageIds.add(rec.storageId);
                  }
                }
              if (allSaved && !protectedStorageIds.has(rec.storageId)) {
                oooIdsToDelete.add(rec.storageId);
              }
            } else {
              // 全部为 unowned（属于其他文件 B）：坚决保护
              protectedStorageIds.add(rec.storageId);
            }
          } catch {
            // 无法解密证明归属当前清单的行一律保护
            protectedStorageIds.add(rec.storageId);
          }
        }
      } catch {
        // 兼容不支持 file_transfer_list 的精简测试替身
      }

      for (const cid of consumedIds) {
        if (protectedStorageIds.has(cid)) continue;
        // 若持久层中已不存在该行或未标记受保护，允许安全补删
        if (!persistedById.has(cid)) {
          oooIdsToDelete.add(cid);
        }
      }

      for (const tid of oooIdsToDelete) {
        if (protectedStorageIds.has(tid)) continue;
        if (!isRetireSessionActive()) return;
        await tauri.fileTransferDelete(tid, wsEpoch || undefined, params.writeToken ?? undefined).catch(() => {});
      }
    },
    [isLocalCryptoReady],
  );

  const finalizeIncomingTransfer = useCallback(
    async (
      state: IncomingFileEntry,
      startEpoch: number,
      wsEpoch: string,
      writeToken: number | null,
    ) => {
      if (state.finalizing) return;
      state.finalizing = true;
      const { manifest, storageId } = state;
      const isStillOwner = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady() &&
        !tombstonedStorageIdsRef.current.has(storageId) &&
        incomingFilesRef.current.get(storageId) === state;
      try {
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已取消，中止最终组装");
        }
        updateFileTransfer(storageId, {
          storageId,
          completedChunks: manifest.totalChunks,
          stage: "verifying",
          status: "receiving",
        });
        await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
          tauri.attachmentAssemble(storageId, manifest.totalChunks, ep, writeToken ?? undefined),
        );
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已取消，中止完整性校验");
        }
        const ok = await verifyAssembledFileIntegrity(
          storageId,
          manifest.size,
          manifest.sha256,
          manifest.totalChunks,
        );
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已替换，中止完整性提交");
        }
        if (!ok) {
          // 仅确认文件缺失/格式损坏/SHA-256 不一致且当前会话仍为该传输实例归属者时才删除残损文件与日志；瞬时 I/O 异常会由上方直接抛出并保留恢复状态（P0-10, NEW8-P1-01）
          const curEp = resolveSameSessionWsEpoch(startEpoch, writeToken, wsEpoch) || undefined;
          await tauri.attachmentDelete(storageId, curEp, writeToken ?? undefined).catch(() => {});
          await tauri.fileTransferDelete(storageId, curEp, writeToken ?? undefined).catch(() => {});
          if (incomingFilesRef.current.get(storageId) === state) {
            incomingFilesRef.current.delete(storageId);
          }
          if (
            sessionEpochRef.current === startEpoch &&
            activeWriteTokenRef.current === writeToken &&
            unlockedRef.current
          ) {
            updateFileTransfer(storageId, {
              stage: "error",
              status: "error",
              canRetryDownload: false,
              error: "文件完整性或长度校验失败（SHA-256 不一致）",
            });
          }
          throw new Error("文件完整性或长度校验失败（SHA-256 不一致）");
        }
        // P1-10 & NEW8-P1-01 & I-4: 绝不吞掉 verified 标记失败，强制绑定持久工作区代次与活跃写会话令牌（同会话合法轮换/清理时自动跟随最新 epoch）
        await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
          tauri.attachmentMarkVerified(
            storageId,
            {
              format: "pga2",
              plainSize: manifest.size,
              sha256: manifest.sha256,
              totalChunks: manifest.totalChunks,
            },
            ep,
            writeToken ?? undefined,
          ),
        );
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已替换，中止终验提交");
        }
        await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
          tauri.fileTransferDelete(storageId, ep, writeToken ?? undefined),
        ).catch(() => {});
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已替换，中止终验后续清理");
        }
        await retireOwnedOooChunksForManifest({
          senderFpr: state.senderFpr,
          contactId: state.contactId,
          groupId: state.groupId,
          manifest,
          wsEpoch: resolveSameSessionWsEpoch(startEpoch, writeToken, wsEpoch),
          startEpoch,
          writeToken,
          consumedIds: state.consumedOooStorageIds,
        });
        if (!isStillOwner()) {
          throw new Error("会话已锁定或传输已替换，中止完成索引提交");
        }
        // NEW6-P2-01 & NEW8-P1-01: 仅在仍为本会话当前传输归属者时更新完成索引与持久化，严禁锁屏态或旧回调污染共享引用
        if (state.seenChunkKeys.size > 0) {
          const normSender = normalizeFpr(state.senderFpr);
          const convKey = state.groupId
            ? `g:${state.groupId}`
            : state.contactId != null
              ? `c:${state.contactId}`
              : `p:${normSender}`;
          const primaryOooKey = deriveLocalStorageId(normSender, manifest.fileId, { conversationKey: convKey });
          for (const ck of state.seenChunkKeys) {
            completedChunkKeysRef.current.add(`${primaryOooKey}:${ck}`);
          }
          while (completedChunkKeysRef.current.size > MAX_COMPLETED_CHUNK_KEYS) {
            const oldest = completedChunkKeysRef.current.values().next().value;
            if (oldest !== undefined) completedChunkKeysRef.current.delete(oldest);
            else break;
          }
          const encCompleted = await pqSession.encryptLocalStringWithSession(
            null,
            JSON.stringify([...completedChunkKeysRef.current]),
            "completed-chunks",
          );
          if (!isStillOwner()) {
            throw new Error("会话已锁定或传输已替换，中止完成索引写入");
          }
          await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
            tauri.settingsSet(COMPLETED_CHUNK_KEYS_SETTING, encCompleted, ep, writeToken ?? undefined),
          ).catch(() => {});
          if (!isStillOwner()) {
            throw new Error("会话已锁定或传输已替换，中止终验完成态发布");
          }
        }
        state.completed = true;
        if (incomingFilesRef.current.get(storageId) === state) {
          incomingFilesRef.current.delete(storageId);
        }
        updateFileTransfer(storageId, {
          storageId,
          completedChunks: manifest.totalChunks,
          stage: "ready",
          status: "ready",
          error: null,
        });
      } catch (err) {
        state.finalizing = false;
        if (
          sessionEpochRef.current === startEpoch &&
          activeWriteTokenRef.current === writeToken &&
          unlockedRef.current &&
          incomingFilesRef.current.get(storageId) === state
        ) {
          updateFileTransfer(storageId, {
            stage: "error",
            status: "error",
            error: err instanceof Error ? err.message : String(err),
          });
        }
        throw err;
      }
    },
    [resolveSameSessionWsEpoch, retireOwnedOooChunksForManifest, updateFileTransfer, verifyAssembledFileIntegrity, withSameSessionEpochRetry],
  );

  const withFileSlotLock = useCallback(async <T,>(storageId: string, fn: () => Promise<T>): Promise<T> => {
    const prev = fileSlotQueueRef.current.get(storageId) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(fn);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    fileSlotQueueRef.current.set(storageId, tail);
    try {
      return await run;
    } finally {
      if (fileSlotQueueRef.current.get(storageId) === tail) {
        fileSlotQueueRef.current.delete(storageId);
      }
    }
  }, []);

  /** I-7: 严格有界并发（≤2 路）与总内存字节预算（严格 ≤64 MiB）的 PGB1 旁路下载调度器（含账号级 429 冷却） */
  const MAX_CONCURRENT_BYPASS_DOWNLOADS = 2;
  const MAX_INFLIGHT_BYPASS_BYTES = 64 * 1024 * 1024;
  const MAX_BYPASS_TRANSIENT_RETRIES = 3;
  const BYPASS_429_FALLBACK_BACKOFF_MS = [15_000, 30_000, 62_000] as const;

  const pumpIncomingBlobBypassQueue = useCallback(() => {
    const curRateKey = bypassRateLimitKey(relayClientRef.current?.url);
    const rateUntil = bypassRateLimitUntilRef.current.get(curRateKey) ?? 0;
    const cooldownRemain = rateUntil - Date.now();
    if (cooldownRemain > 0) {
      if (!bypassRateLimitTimerRef.current) {
        bypassRateLimitTimerRef.current = setTimeout(() => {
          bypassRateLimitTimerRef.current = null;
          pumpIncomingBlobBypassQueue();
        }, cooldownRemain);
      }
      return;
    }
    if (rateUntil > 0) {
      bypassRateLimitUntilRef.current.delete(curRateKey);
    }
    while (bypassDownloadQueueRef.current.length > 0) {
      const inFlight = bypassDownloadsInFlightRef.current;
      if (inFlight.size >= MAX_CONCURRENT_BYPASS_DOWNLOADS) return;
      let inFlightBytes = 0;
      for (const task of inFlight.values()) inFlightBytes += task.blobSize;
      const next = bypassDownloadQueueRef.current[0];
      const nextSize = next.entry.manifest.blobBypass?.blobSize ?? 0;
      // I-7: 单个大对象本身超出 64 MiB 安全内存预算时明确拒绝，不突破内存上限
      if (nextSize > MAX_INFLIGHT_BYPASS_BYTES) {
        bypassDownloadQueueRef.current.shift();
        if (incomingFilesRef.current.get(next.storageId) === next.entry && !next.entry.completed) {
          updateFileTransfer(next.storageId, {
            stage: "error",
            status: "error",
            canRetryDownload: false,
            error: "该加密大对象超过本机安全内存上限（64 MiB），已拒绝整包拉取；请让发送方改用分片或离线加密文件传输",
          });
        }
        continue;
      }
      if (inFlightBytes + nextSize > MAX_INFLIGHT_BYPASS_BYTES) {
        return;
      }
      bypassDownloadQueueRef.current.shift();
      if (incomingFilesRef.current.get(next.storageId) !== next.entry || next.entry.completed) {
        continue;
      }
      void startIncomingBlobBypassDownloadRef.current?.(next.entry, next.opts);
    }
  }, [bypassRateLimitKey, updateFileTransfer]);

  const enqueueIncomingBlobBypassDownload = useCallback(
    (
      entry: IncomingFileEntry,
      opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null; resumeKey?: string; attempt?: number },
    ) => {
      const storageId = entry.storageId;
      if (!entry.manifest.blobBypass || entry.completed) return;
      const pendingTimer = bypassDownloadRetryTimersRef.current.get(storageId);
      if (pendingTimer) {
        clearTimeout(pendingTimer);
        bypassDownloadRetryTimersRef.current.delete(storageId);
      }
      const existing = bypassDownloadsInFlightRef.current.get(storageId);
      const curClient = relayClientRef.current;
      const curConnGen = curClient?.getConnectionGen() ?? -1;
      if (existing && existing.client === curClient && existing.connGen === curConnGen) {
        return;
      }
      const dupIdx = bypassDownloadQueueRef.current.findIndex((q) => q.storageId === storageId);
      if (dupIdx >= 0) {
        bypassDownloadQueueRef.current[dupIdx] = { storageId, entry, opts };
      } else {
        bypassDownloadQueueRef.current.push({ storageId, entry, opts });
      }
      pumpIncomingBlobBypassQueue();
    },
    [pumpIncomingBlobBypassQueue],
  );
  enqueueIncomingBlobBypassDownloadRef.current = enqueueIncomingBlobBypassDownload;

  /** 可恢复、可取消、受槽锁保护的入站 PGB1 加密大对象旁路下载与终验流程（按任务实例隔离，支持手动重连无缝接管、429/503 自动退避重试与来源中继校验） */
  const startIncomingBlobBypassDownload = useCallback(
    async (
      entry: IncomingFileEntry,
      opts?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null; resumeKey?: string; attempt?: number },
    ): Promise<boolean> => {
      const bypassPtr = entry.manifest.blobBypass;
      if (!bypassPtr || entry.completed) return false;
      const storageId = entry.storageId;
      const attempt = opts?.attempt ?? 0;

      const startEpoch = opts?.startEpoch ?? sessionEpochRef.current;
      const wsEpoch = opts?.wsEpoch ?? workspaceEpochRef.current;
      const writeToken = opts?.writeToken !== undefined ? opts.writeToken : activeWriteTokenRef.current;
      const isEntryStillAlive = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady() &&
        !tombstonedStorageIdsRef.current.has(storageId) &&
        incomingFilesRef.current.get(storageId) === entry;

      if (!isEntryStillAlive()) return false;

      if (bypassPtr.blobSize > MAX_INFLIGHT_BYPASS_BYTES) {
        updateFileTransfer(storageId, {
          stage: "error",
          status: "error",
          canRetryDownload: false,
          error: "该加密大对象超过本机安全内存上限（64 MiB），已拒绝整包拉取；请让发送方改用分片或离线加密文件传输",
        });
        return false;
      }

      // CLIENT-3: 若全部分片已落盘而此前 finalizeIncomingTransfer 偶发失败，重试时直接补跑终验（无需重下或在线）
      if (entry.receivedIndices.size >= entry.manifest.totalChunks) {
        const prev = bypassDownloadsInFlightRef.current.get(storageId);
        if (prev && prev.client === null) return false;
        if (prev) prev.abortCtrl.abort();
        const runId = ++bypassDownloadSeqRef.current;
        const localAbort = new AbortController();
        bypassDownloadsInFlightRef.current.set(storageId, {
          runId,
          client: null,
          connGen: -1,
          abortCtrl: localAbort,
          blobSize: 0,
        });
        if (opts?.resumeKey) autoResumedBypassKeysRef.current.add(opts.resumeKey);
        beginActiveFileTransfer();
        updateFileTransfer(storageId, {
          completedChunks: entry.receivedIndices.size,
          stage: "verifying",
          status: "receiving",
          canRetryDownload: true,
          error: null,
        });
        try {
          await withFileSlotLock(storageId, async () => {
            if (!isEntryStillAlive() || entry.completed) return;
            await finalizeIncomingTransfer(entry, startEpoch, wsEpoch, writeToken);
          });
        } catch (err) {
          if (!isEntryStillAlive()) return false;
          updateFileTransfer(storageId, {
            stage: "error",
            status: "error",
            canRetryDownload: true,
            error: err instanceof Error ? err.message : "校验加密大对象完整性失败",
          });
        } finally {
          endActiveFileTransfer();
          if (bypassDownloadsInFlightRef.current.get(storageId)?.runId === runId) {
            bypassDownloadsInFlightRef.current.delete(storageId);
          }
          pumpIncomingBlobBypassQueue();
        }
        return true;
      }

      const bypassClient = relayClientRef.current;
      const bypassConnGen = bypassClient?.getConnectionGen() ?? -1;
      const token = bypassClient?.getActiveToken() ?? null;
      if (!bypassClient || !bypassClient.url || !token || bypassClient.status !== "online") {
        updateFileTransfer(storageId, {
          stage: "error",
          status: "error",
          canRetryDownload: true,
          error: "中继未在线或会话令牌不可用，请重连后点击重试下载",
        });
        return false;
      }

      // I-2: 若清单记录了来源中继，禁止向已切换到的其他中继发起 GET /blobs 请求
      if (entry.sourceRelayUrl) {
        const currentNormUrl = normalizeRelayUrl(bypassClient.url, { allowInsecure: true });
        if (currentNormUrl !== entry.sourceRelayUrl) {
          updateFileTransfer(storageId, {
            stage: "error",
            status: "error",
            canRetryDownload: true,
            error: "该文件保存在原私人中继，切回原中继后将自动恢复或点击重试下载",
          });
          return false;
        }
      }

      // I-3: 若已有在途下载属于同一客户端与同一连接代次则跳过；若属于旧连接则立即中止旧任务并由新连接实例无缝接管
      const existingInFlight = bypassDownloadsInFlightRef.current.get(storageId);
      if (existingInFlight) {
        if (existingInFlight.client === bypassClient && existingInFlight.connGen === bypassConnGen) {
          return false;
        }
        existingInFlight.abortCtrl.abort();
      }

      const runId = ++bypassDownloadSeqRef.current;
      const abortCtrl = new AbortController();
      const isBypassStillValid = () =>
        isEntryStillAlive() &&
        relayClientRef.current === bypassClient &&
        bypassClient.getConnectionGen() === bypassConnGen &&
        bypassDownloadsInFlightRef.current.get(storageId)?.runId === runId;

      bypassDownloadsInFlightRef.current.set(storageId, {
        runId,
        client: bypassClient,
        connGen: bypassConnGen,
        abortCtrl,
        blobSize: bypassPtr.blobSize,
      });
      if (opts?.resumeKey) autoResumedBypassKeysRef.current.add(opts.resumeKey);
      fileAbortersRef.current.set(storageId, abortCtrl);
      fileAbortersRef.current.set(entry.manifest.fileId, abortCtrl);
      beginActiveFileTransfer();
      updateFileTransfer(storageId, {
        completedChunks: entry.receivedIndices.size,
        stage: "transferring",
        status: "receiving",
        canRetryDownload: true,
        error: null,
      });

      let fileKeyBytes: Uint8Array | null = null;
      let markedError = false;
      let scheduledTransientRetry = false;
      try {
        const rawPgb1 = await downloadEncryptedRelayBlob(
          bypassClient.url,
          token,
          bypassPtr,
          roomFetch,
          abortCtrl.signal,
        );
        if (abortCtrl.signal.aborted || !isBypassStillValid()) return true;
        const packedChunks = unpackEncryptedBlobContainer(rawPgb1, entry.manifest.totalChunks);
        fileKeyBytes = unb64(entry.manifest.fileKeyB64);
        if (fileKeyBytes.byteLength !== 32) {
          throw new Error("文件密钥长度异常");
        }
        await withFileSlotLock(storageId, async () => {
          if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
          for (const ch of packedChunks) {
            if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
            const plain = decryptFileChunkRaw({
              fileKey: fileKeyBytes!,
              fileId: entry.manifest.fileId,
              idx: ch.idx,
              totalChunks: entry.manifest.totalChunks,
              fileSha256: entry.manifest.sha256,
              nonce: ch.nonce,
              ciphertext: ch.ciphertext,
            });
            try {
              if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
              const localEnc = await pqSession.encryptLocalAttachmentChunkWithSession(
                null,
                storageId,
                ch.idx,
                plain,
                entry.manifest.totalChunks,
              );
              if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
              await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
                tauri.attachmentPutChunk(
                  storageId,
                  ch.idx,
                  bytesToBase64(localEnc),
                  ep,
                  writeToken ?? undefined,
                ),
              );
            } finally {
              zeroizeBytes(plain);
            }
            if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
            entry.receivedIndices.add(ch.idx);
            updateFileTransfer(storageId, {
              completedChunks: entry.receivedIndices.size,
              stage:
                entry.receivedIndices.size >= entry.manifest.totalChunks
                  ? "verifying"
                  : "transferring",
              status: "receiving",
              canRetryDownload: true,
            });
          }
          if (abortCtrl.signal.aborted || !isBypassStillValid()) return;
          // 统一复用 finalizeIncomingTransfer 完成组装、整文件 SHA-256 校验、损坏删盘、清理 file_transfers（不滞留 fileKeyB64）与释放 incomingFilesRef
          await finalizeIncomingTransfer(entry, startEpoch, wsEpoch, writeToken);
        });
      } catch (err) {
        if (abortCtrl.signal.aborted || !isBypassStillValid()) return true;
        // I-7: 无论本文件是否已耗尽重试次数，每次 429 先更新按账号与中继隔离的冷却截止时间，阻止其余排队任务立刻碰撞限流
        if (err instanceof BlobHttpError && err.status === 429) {
          const rateKey = bypassRateLimitKey(bypassClient.url);
          const cooldownMs =
            err.retryAfterMs ??
            BYPASS_429_FALLBACK_BACKOFF_MS[Math.min(attempt, BYPASS_429_FALLBACK_BACKOFF_MS.length - 1)];
          const prevUntil = bypassRateLimitUntilRef.current.get(rateKey) ?? 0;
          bypassRateLimitUntilRef.current.set(rateKey, Math.max(prevUntil, Date.now() + cooldownMs));
        }
        // I-7 & I-1: 遇到 429 限流或 503 瞬态 I/O 繁忙时自动按退避间隔重排下载，不直接退回手动重试；
        // 429 优先采用服务端 Retry-After，无头时按完整 60s 限流窗口退避
        if (
          err instanceof BlobHttpError &&
          (err.status === 429 || err.status === 503) &&
          attempt < MAX_BYPASS_TRANSIENT_RETRIES
        ) {
          const delayMs =
            err.status === 429
              ? (err.retryAfterMs ?? BYPASS_429_FALLBACK_BACKOFF_MS[Math.min(attempt, BYPASS_429_FALLBACK_BACKOFF_MS.length - 1)])
              : (err.retryAfterMs ?? Math.min(30_000, 2_000 * 2 ** attempt));
          scheduledTransientRetry = true;
          const prevTimer = bypassDownloadRetryTimersRef.current.get(storageId);
          if (prevTimer) clearTimeout(prevTimer);
          const timer = setTimeout(() => {
            bypassDownloadRetryTimersRef.current.delete(storageId);
            if (!isEntryStillAlive() || entry.completed) return;
            enqueueIncomingBlobBypassDownloadRef.current?.(entry, {
              startEpoch,
              wsEpoch,
              writeToken,
              attempt: attempt + 1,
            });
          }, delayMs);
          bypassDownloadRetryTimersRef.current.set(storageId, timer);
          updateFileTransfer(storageId, {
            stage: "transferring",
            status: "receiving",
            canRetryDownload: true,
            error: null,
          });
          return true;
        }
        markedError = true;
        updateFileTransfer(storageId, {
          stage: "error",
          status: "error",
          canRetryDownload: true,
          error: err instanceof Error ? err.message : "下载或校验加密大对象失败",
        });
      } finally {
        if (fileKeyBytes) zeroizeBytes(fileKeyBytes);
        endActiveFileTransfer();
        const isCurrentOwner = bypassDownloadsInFlightRef.current.get(storageId)?.runId === runId;
        if (isCurrentOwner) {
          bypassDownloadsInFlightRef.current.delete(storageId);
        }
        if (fileAbortersRef.current.get(storageId) === abortCtrl) {
          fileAbortersRef.current.delete(storageId);
        }
        if (fileAbortersRef.current.get(entry.manifest.fileId) === abortCtrl) {
          fileAbortersRef.current.delete(entry.manifest.fileId);
        }
        // I-3: 若本任务是当前唯一占位者，因断连/重连提前退出而未完成（且用户未主动取消、也未进入 429/503 自动退避），
        // 若已有新在线同源中继则立即重调度下载，否则转为可重试 error 状态，绝不遗留僵死 receiving！
        if (isCurrentOwner && !entry.completed && !markedError && !scheduledTransientRetry && isEntryStillAlive()) {
          const curClient = relayClientRef.current;
          const curNormUrl = curClient?.url ? normalizeRelayUrl(curClient.url, { allowInsecure: true }) : "";
          const sameSource = !entry.sourceRelayUrl || (curNormUrl && curNormUrl === entry.sourceRelayUrl);
          if (
            curClient &&
            curClient.status === "online" &&
            sameSource &&
            (curClient !== bypassClient || curClient.getConnectionGen() !== bypassConnGen)
          ) {
            setTimeout(() => {
              if (incomingFilesRef.current.get(storageId) === entry && !entry.completed) {
                enqueueIncomingBlobBypassDownloadRef.current?.(entry);
              }
            }, 0);
          } else {
            updateFileTransfer(storageId, {
              stage: "error",
              status: "error",
              canRetryDownload: true,
              error: sameSource
                ? "中继连接已断开，重连后将自动恢复或点击重试下载"
                : "该文件保存在原私人中继，切回原中继后将自动恢复或点击重试下载",
            });
          }
        }
        pumpIncomingBlobBypassQueue();
      }
      return true;
    },
    [
      beginActiveFileTransfer,
      bypassRateLimitKey,
      endActiveFileTransfer,
      finalizeIncomingTransfer,
      isLocalCryptoReady,
      pumpIncomingBlobBypassQueue,
      roomFetch,
      updateFileTransfer,
      withFileSlotLock,
      withSameSessionEpochRetry,
    ],
  );
  startIncomingBlobBypassDownloadRef.current = startIncomingBlobBypassDownload;

  const retryIncomingFileDownload = useCallback(
    async (storageId: string): Promise<void> => {
      if (!unlockedRef.current || !isLocalCryptoReady()) {
        toast("请先解锁身份后再重试下载", "error");
        return;
      }
      const entry = incomingFilesRef.current.get(storageId);
      if (!entry || !entry.manifest.blobBypass) {
        toast("该附件无法从大对象旁路重试，请让发送方重发", "info");
        return;
      }
      if (entry.manifest.blobBypass.blobSize > MAX_INFLIGHT_BYPASS_BYTES) {
        updateFileTransfer(storageId, {
          stage: "error",
          status: "error",
          canRetryDownload: false,
          error: "该加密大对象超过本机安全内存上限（64 MiB），已拒绝整包拉取；请让发送方改用分片或离线加密文件传输",
        });
        toast("该加密大对象超过本机安全内存上限（64 MiB）", "error");
        return;
      }
      if (entry.receivedIndices.size < entry.manifest.totalChunks && relayClientRef.current?.status !== "online") {
        toast("私人中继未在线，请先连接中继后重试下载", "error");
        return;
      }
      // I-7: 手动重试同样统一进入有界并发与内存预算调度器，禁止绕过调度器突破并发/字节上限
      updateFileTransfer(storageId, {
        stage: entry.receivedIndices.size >= entry.manifest.totalChunks ? "verifying" : "transferring",
        status: "receiving",
        canRetryDownload: true,
        error: null,
      });
      enqueueIncomingBlobBypassDownload(entry);
    },
    [enqueueIncomingBlobBypassDownload, isLocalCryptoReady, toast, updateFileTransfer],
  );

  const wasConvDeletedSince = useCallback(
    (sinceGen: number, scope: { contactId: number | null; senderFpr: string; groupId: string | null }): boolean => {
      if (convDeleteGenRef.current === sinceGen) return false;
      const normSender = normalizeFpr(scope.senderFpr);
      for (const ev of deletedConvEventsRef.current) {
        if (ev.gen <= sinceGen) continue;
        if (scope.groupId && ev.groupId && ev.groupId === scope.groupId) return true;
        if (!scope.groupId && ev.groupId === null) {
          if (scope.contactId != null && ev.contactId != null && ev.contactId === scope.contactId) return true;
          if (normSender && ev.contactFpr && ev.contactFpr === normSender) return true;
        }
      }
      return false;
    },
    [],
  );

  const processIncomingFileChunk = useCallback(
    async (
      state: IncomingFileEntry,
      chunk: FileChunkPayload,
      opts: {
        strictDuplicate?: boolean;
        sourceOooStorageId?: string;
        startEpoch?: number;
        wsEpoch?: string;
        writeToken?: number | null;
      } = {},
    ) => {
      const { manifest, storageId } = state;
      // NEW8-P1-01: 入队前即绑定发起会话代次、工作区代次与写令牌，杜绝跨锁屏/重解锁后唤醒旧回调冒用新会话代次！
      const startEpoch = opts.startEpoch ?? sessionEpochRef.current;
      const wsEpoch = opts.wsEpoch ?? workspaceEpochRef.current;
      const writeToken = opts.writeToken !== undefined ? opts.writeToken : activeWriteTokenRef.current;
      return withFileSlotLock(storageId, async () => {
        const isSessionStillValid = () =>
          sessionEpochRef.current === startEpoch &&
          activeWriteTokenRef.current === writeToken &&
          unlockedRef.current &&
          isLocalCryptoReady() &&
          !tombstonedStorageIdsRef.current.has(storageId);
        if (!isSessionStillValid()) {
          throw new Error("会话已锁定或已切换，拒绝写入过时文件分片");
        }
        if (
          (state.sessionEpoch !== undefined && state.sessionEpoch !== startEpoch) ||
          (state.writeToken !== undefined && state.writeToken !== writeToken)
        ) {
          throw new Error("该文件传输所属会话已过期，拒绝写入过时分片");
        }
        // P0-10 & NEW8-P1-01: 仅在确认仍属同一发起会话与实例后，才接受 state.completed 幂等返回，绝不让旧会话回调借新会话误发 ACK！
        if (state.completed) {
          if (opts.strictDuplicate) {
            throw new Error(`加密文件包含重复的分片 #${chunk.idx}`);
          }
          return;
        }
        if (incomingFilesRef.current.get(storageId) !== state) {
          throw new Error("该文件传输已结束或已被替换，拒绝写入过时分片");
        }
        if (chunk.totalChunks !== manifest.totalChunks || chunk.idx < 0 || chunk.idx >= manifest.totalChunks) {
          throw new Error("文件分片索引与清单不匹配");
        }
        if (state.receivedIndices.has(chunk.idx)) {
          if (opts.strictDuplicate) {
            throw new Error(`加密文件包含重复的分片 #${chunk.idx}`);
          }
          // NEW6-P1-03: 无论来自 OOO 还是在线直投重试，均先经 AEAD 确认分片归属本清单；
          // 若全部分片已收齐但此前终验/标记失败导致尚未 completed，必须重入 finalizeIncomingTransfer，绝不提前返回成功并发 ACK！
          decryptFileChunk({
            fileKey: unb64(manifest.fileKeyB64),
            fileId: manifest.fileId,
            idx: chunk.idx,
            totalChunks: manifest.totalChunks,
            fileSha256: manifest.sha256,
            nonceB64: chunk.nonceB64,
            ctB64: chunk.ctB64,
          });
          if (opts.sourceOooStorageId) {
            state.consumedOooStorageIds.add(opts.sourceOooStorageId);
          }
          state.seenChunkKeys.add(makeOooChunkKey(chunk));
          if (state.receivedIndices.size >= manifest.totalChunks && !state.finalizing && !state.completed) {
            await finalizeIncomingTransfer(state, startEpoch, wsEpoch, writeToken);
          }
          if (!isSessionStillValid()) {
            throw new Error("会话在重试终验期间已锁定，中止确认");
          }
          return;
        }
        const plain = decryptFileChunk({
          fileKey: unb64(manifest.fileKeyB64),
          fileId: manifest.fileId,
          idx: chunk.idx,
          totalChunks: manifest.totalChunks,
          fileSha256: manifest.sha256,
          nonceB64: chunk.nonceB64,
          ctB64: chunk.ctB64,
        });
        // P1-05 & NEW-P0-02 & NEW-P1-05: PGA2 认证加密分片，绑定 totalChunks 与末帧标记，且校验代次
        const storedBytes = await pqSession.encryptLocalAttachmentChunkWithSession(
          null,
          storageId,
          chunk.idx,
          plain,
          manifest.totalChunks,
        );
        if (!isSessionStillValid() || incomingFilesRef.current.get(storageId) !== state) {
          throw new Error("会话已锁定或传输已取消，中止分片落盘");
        }
        await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
          tauri.attachmentPutChunk(
            storageId,
            chunk.idx,
            bytesToBase64(storedBytes),
            ep,
            writeToken ?? undefined,
          ),
        );

        // NEW-P0-02 & NEW8-P1-01: 异步写片返回后必须再次核对会话与 DEK 状态，防止锁定后把含 fileKeyB64 的日志明文落盘
        if (!isSessionStillValid() || incomingFilesRef.current.get(storageId) !== state) {
          throw new Error("会话在写入分片期间已锁定，中止日志持久化与 ACK");
        }
        const chunkKey = makeOooChunkKey(chunk);
        state.receivedIndices.add(chunk.idx);
        const hadConsumedOoo = opts.sourceOooStorageId ? state.consumedOooStorageIds.has(opts.sourceOooStorageId) : true;
        const hadSeenKey = state.seenChunkKeys.has(chunkKey);
        if (opts.sourceOooStorageId) {
          state.consumedOooStorageIds.add(opts.sourceOooStorageId);
        }
        state.seenChunkKeys.add(chunkKey);
        const doneCount = state.receivedIndices.size;

        // P0-10: 持久化接收进度（失败必须上抛，阻止服务端 ACK）
        try {
          await persistIncomingTransfer(state, "receiving", false, {
            startEpoch,
            wsEpoch,
            writeToken,
          });
        } catch (journalErr) {
          state.receivedIndices.delete(chunk.idx);
          if (opts.sourceOooStorageId && !hadConsumedOoo) {
            state.consumedOooStorageIds.delete(opts.sourceOooStorageId);
          }
          if (!hadSeenKey) {
            state.seenChunkKeys.delete(chunkKey);
          }
          throw journalErr;
        }

        if (!isSessionStillValid() || state.completed || incomingFilesRef.current.get(storageId) !== state) {
          throw new Error("会话在持久化进度后已锁定，中止状态提交");
        }

        updateFileTransfer(storageId, {
          storageId,
          completedChunks: doneCount,
          stage: doneCount >= manifest.totalChunks ? "verifying" : "transferring",
          status: "receiving",
        });

        if (doneCount >= manifest.totalChunks && !state.finalizing) {
          await finalizeIncomingTransfer(state, startEpoch, wsEpoch, writeToken);
        }
      });
    },
    [finalizeIncomingTransfer, isLocalCryptoReady, persistIncomingTransfer, updateFileTransfer, withFileSlotLock, withSameSessionEpochRetry],
  );

  const drainBufferedOooForKey = useCallback(
    async (
      targetIncoming: IncomingFileEntry,
      oooKey: string,
      guard?: { startEpoch?: number; wsEpoch?: string; writeToken?: number | null },
    ) => {
      const startEpoch = guard?.startEpoch ?? targetIncoming.sessionEpoch ?? sessionEpochRef.current;
      const wsEpoch = guard?.wsEpoch ?? workspaceEpochRef.current;
      const writeToken =
        guard?.writeToken !== undefined
          ? guard.writeToken
          : targetIncoming.writeToken !== undefined
            ? targetIncoming.writeToken
            : activeWriteTokenRef.current;
      const isDrainSessionActive = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      // P0-10 & NEW5-P0-01: 逐片先做 AEAD 归属校验再消费——跳过同 fileId 其他在途文件的缓冲分片并保留原样，
      // 对属于当前清单的分片则逐片成功后再从内存与持久 OOO 日志中移除，遇 I/O 或终验失败原样上抛！
      const unmatchedKeys = new Set<string>();
      for (;;) {
        if (!isDrainSessionActive()) break;
        const entry = incomingOutOfOrderRef.current.get(oooKey);
        if (!entry || entry.chunks.size === 0) break;
        const batch = [...entry.chunks.entries()]
          .filter(([k]) => !unmatchedKeys.has(k))
          .sort(([, a], [, b]) => a.chunk.idx - b.chunk.idx);
        if (batch.length === 0) break;
        let progressed = false;
        for (const [chunkKey, item] of batch) {
          if (!isDrainSessionActive()) return;
          const { chunk, storageId: oooStorageId } = item;
          if (
            chunk.totalChunks !== targetIncoming.manifest.totalChunks ||
            chunk.idx < 0 ||
            chunk.idx >= targetIncoming.manifest.totalChunks
          ) {
            unmatchedKeys.add(chunkKey);
            continue;
          }
          try {
            decryptFileChunk({
              fileKey: unb64(targetIncoming.manifest.fileKeyB64),
              fileId: targetIncoming.manifest.fileId,
              idx: chunk.idx,
              totalChunks: targetIncoming.manifest.totalChunks,
              fileSha256: targetIncoming.manifest.sha256,
              nonceB64: chunk.nonceB64,
              ctB64: chunk.ctB64,
            });
          } catch {
            unmatchedKeys.add(chunkKey);
            continue;
          }
          await processIncomingFileChunk(targetIncoming, chunk, {
            sourceOooStorageId: oooStorageId,
            startEpoch,
            wsEpoch,
            writeToken,
          });
          if (!isDrainSessionActive()) return;
          const curEntry = incomingOutOfOrderRef.current.get(oooKey);
          const removed = curEntry?.chunks.get(chunkKey);
          if (curEntry && removed) {
            curEntry.chunks.delete(chunkKey);
            const estBytes = removed.chunk.ctB64.length + removed.chunk.nonceB64.length + 128;
            incomingOutOfOrderBytesRef.current = Math.max(0, incomingOutOfOrderBytesRef.current - estBytes);
            const survivingSiblings = [...curEntry.chunks.entries()].filter(([, x]) => x.storageId === removed.storageId);
            if (survivingSiblings.length === 0) {
              await tauri.fileTransferDelete(removed.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
            } else if (isLocalCryptoReady()) {
              // NEW6-P0-01: 若仍有未消费兄弟分片共享历史合并行，先将兄弟分片逐条落盘为独立行，再删除旧合并行
              let allRewritten = true;
              for (const [sck, sitem] of survivingSiblings) {
                if (!isDrainSessionActive()) return;
                const newSid = `ooo_${oooKey}:${sck}`;
                try {
                  const encSib = await pqSession.encryptLocalStringWithSession(
                    null,
                    JSON.stringify({ oooKey, chunk: sitem.chunk }),
                    "file-transfer",
                  );
                  if (!isDrainSessionActive()) return;
                  await tauri.fileTransferUpsert(
                    {
                      storageId: newSid,
                      fileId: sitem.chunk.fileId,
                      senderFpr: curEntry.senderFpr,
                      direction: "in",
                      contactId: curEntry.contactId,
                      groupId: curEntry.groupId,
                      status: "pending-ooo",
                      verified: false,
                      payload: encSib,
                      updatedAt: Date.now(),
                    },
                    wsEpoch || undefined,
                    writeToken ?? undefined,
                  );
                  sitem.storageId = newSid;
                } catch {
                  allRewritten = false;
                }
              }
              if (allRewritten && isDrainSessionActive()) {
                await tauri.fileTransferDelete(removed.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
              }
            }
            if (curEntry.chunks.size === 0) {
              incomingOutOfOrderRef.current.delete(oooKey);
            }
          }
          progressed = true;
        }
        if (!isDrainSessionActive()) return;
        if (!incomingOutOfOrderRef.current.has(oooKey)) {
          await tauri.fileTransferDelete(`ooo_${oooKey}`, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
          break;
        }
        if (!progressed) break;
      }
    },
    [processIncomingFileChunk],
  );

  const receivePasteInternal = useCallback(
    async (
      text: string,
      contextContactId: number | null,
      opts: {
        senderFpr?: string;
        groupId?: string | null;
        roomId?: string | null;
        expectedOuterMsgId?: string | null;
        requireContext?: boolean;
        allowInspectDuplicateManifest?: boolean;
        expectedSessionEpoch?: number;
        expectedWriteToken?: number | null;
        channel?: MessageChannel;
        serverQueuedAt?: number | null;
        sourceRelayUrl?: string | null;
      } = {},
    ): Promise<ReceiveReport> => {
      const report: ReceiveReport = { addedCount: 0, duplicates: 0, noBlocks: false, progress: [], errors: [] };
      const callEpoch = opts.expectedSessionEpoch ?? sessionEpochRef.current;
      const callWriteToken =
        opts.expectedWriteToken !== undefined ? opts.expectedWriteToken : activeWriteTokenRef.current;
      const callWsEpoch = workspaceEpochRef.current;
      const isCallSessionActive = () =>
        sessionEpochRef.current === callEpoch &&
        activeWriteTokenRef.current === callWriteToken &&
        unlockedRef.current &&
        isLocalCryptoReady();
      const { blocks } = parseBlocks(text);
      if (blocks.length === 0) {
        report.noBlocks = true;
        return report;
      }
      const groupIds = new Map<string, string>();
      const groupsById = new Map(groupsRef.current.map((g) => [g.id, g]));
      const senders = new Map<string, string>();

      for (const b of blocks) {
        if (b.msgId) {
          if (opts.groupId) groupIds.set(b.msgId, opts.groupId);
          if (opts.senderFpr) senders.set(b.msgId, normalizeFpr(opts.senderFpr));
        }
      }

      const groupsMap = new Map<string, ParsedBlock[]>();
      for (const b of blocks) {
        if (!groupsMap.has(b.msgId)) groupsMap.set(b.msgId, []);
        groupsMap.get(b.msgId)!.push(b);
      }

      for (const [msgId, group] of groupsMap) {
        if (opts.expectedOuterMsgId && opts.expectedOuterMsgId !== msgId) {
          report.permanentReject = true;
          report.errors.push(`消息外层 ID（${opts.expectedOuterMsgId}）与信封 ID（${msgId}）不一致，已拒绝`);
          continue;
        }
        const controlAlreadyProcessed = processedControlIdsRef.current.has(msgId);
        const existsInDb =
          !controlAlreadyProcessed &&
          (await tauri.messageExists(msgId, senders.get(msgId) ?? null, groupIds.get(msgId) ?? null));
        const alreadyExists = controlAlreadyProcessed || existsInDb;
        // P0-10 & P0-11 & NEW5-P1-01: 若存在未排空的预清单 OOO 缓冲、进行中文件、既有附件消息，
        // 或持久层中存在任何未验证的入站传输日志（含首次清单写完 message_add 后第二次 persistIncomingTransfer 被拒后的状态），
        // 一律放行进入清单完成度与恢复检查，绝不提前误判为重复并发送 ACK！
        let hasPendingFileWork =
          incomingOutOfOrderRef.current.size > 0 ||
          incomingFilesRef.current.size > 0 ||
          (existsInDb &&
            Object.values(messagesRef.current).some((list) =>
              list.some((m) => m.msgId === msgId && parseAttachmentMessage(m.body) !== null),
            ));
        if (existsInDb && !controlAlreadyProcessed && !hasPendingFileWork) {
          try {
            const persistedTransfers = await tauri.fileTransferList();
            if (persistedTransfers.some((r) => r.direction === "in" && !r.verified)) {
              hasPendingFileWork = true;
            }
          } catch {
            hasPendingFileWork = true;
          }
        }
        if ((controlAlreadyProcessed || (existsInDb && !hasPendingFileWork)) && !opts.allowInspectDuplicateManifest) {
          report.duplicates++;
          continue;
        }
        const groupId = groupIds.get(msgId) ?? null;
        const senderFpr = senders.get(msgId) ?? null;

        const existing = (await tauri.partialList()).find((p) => p.msgId === msgId);
        const received: Record<string, string> = existing ? JSON.parse(existing.received) : {};
        for (const b of group) {
          if (b.ok && b.payload) received[String(b.index)] = bytesToBase64(b.payload);
        }
        const total = Math.max(...group.map((b) => b.total));
        const upserted: PartialMessage = {
          msgId,
          total,
          received: JSON.stringify(received),
          contextContactId,
          createdAt: existing?.createdAt ?? Date.now(),
        };

        const all: ParsedBlock[] = Object.entries(received).map(([idx, b64Str]) => ({
          msgId,
          index: Number(idx),
          total,
          payload: base64ToBytes(b64Str),
          ok: true,
        }));
        const corruptIdx = group.filter((b) => !b.ok).map((b) => b.index);
        const asm = assemble(all);

        if (asm.complete && asm.binary) {
          try {
            let resolved: {
              text: string;
              contact: Contact | null;
              signatureOk: boolean;
              verifiedSenderFpr: string | null;
              signedMsgId: string | null;
              sentAt: number | null;
            } | null = null;

            if (isSealV2(asm.binary) && pqMetaRef.current && identityRef.current) {
              resolved = await openSealV2Message(asm.binary, {
                senderFpr,
                groupId,
                roomId: opts.roomId ?? null,
                expectedMsgId: msgId,
                requireContext: opts.requireContext,
              });
            } else {
              // 经典 PGP 路径：统一提取经验证的 PGP Armor，网络消息严格校验发送者、roomId、msgId 与 recipients（P1-16）
              if (senderFpr) {
                const claimedContact = contactsRef.current.find(
                  (c) => normalizeFpr(c.fingerprint) === senderFpr,
                );
                const verifyArmor = claimedContact ? extractPgpPublicKey(claimedContact.publicKey) : null;
                if (!claimedContact || !verifyArmor) {
                  throw new MissingSenderKeyError("key", `未找到发送者 ${senderFpr.slice(0, 8)} 的有效 PGP 公钥`);
                }
                let r;
                try {
                  r = await pgp.decryptFrom(asm.binary, verifyArmor);
                } catch (decErr) {
                  // NEW-P1-02: 私钥已解锁且已匹配发送者公钥，仍无法解析/解密该密文包时，标记永久错误避免阻塞中继 64 槽窗口
                  if (opts.requireContext && pgp.isUnlocked() && unlockedRef.current) {
                    report.permanentReject = true;
                  }
                  throw decErr;
                }
                if (!r.signatureOk) {
                  report.permanentReject = true;
                  throw new Error("PGP 签名与声明发送者不匹配，已隔离异常消息");
                }
                const decoded = pgp.decodePgpContext(r.text);
                if (opts.requireContext) {
                  if (!decoded.ctx) {
                    report.permanentReject = true;
                    throw new Error("网络消息缺少签名上下文绑定，已拒绝");
                  }
                  if (normalizeFpr(decoded.ctx.from) !== senderFpr) {
                    report.permanentReject = true;
                    throw new Error("PGP 内文发送者与外层声明不一致，已拒绝");
                  }
                  if (opts.roomId && decoded.ctx.roomId !== opts.roomId) {
                    report.permanentReject = true;
                    throw new Error("PGP 消息房间上下文不匹配（疑似跨房间重放或旧版客户端队列不兼容），已拒绝");
                  }
                  if (!decoded.ctx.msgId || decoded.ctx.msgId !== msgId) {
                    report.permanentReject = true;
                    throw new Error("PGP 消息缺少内层 msgId 或与信封不一致，已拒绝");
                  }
                  const myNormFpr = normalizeFpr(identityRef.current?.fingerprint);
                  if (
                    myNormFpr &&
                    (!Array.isArray(decoded.ctx.recipients) ||
                      !decoded.ctx.recipients.some((f) => normalizeFpr(f) === myNormFpr))
                  ) {
                    report.permanentReject = true;
                    throw new Error("PGP 消息收件人列表不包含本机指纹，已拒绝");
                  }
                }
                if (groupId) {
                  const g = groupsById.get(groupId);
                  if (g && !g.members.some((m) => normalizeFpr(m) === senderFpr)) {
                    report.permanentReject = true;
                    throw new Error("发送者不在该群聊成员名单内");
                  }
                }
                resolved = {
                  text: decoded.text,
                  contact: claimedContact,
                  signatureOk: true,
                  verifiedSenderFpr: senderFpr,
                  signedMsgId: decoded.ctx?.msgId ?? null,
                  sentAt: decoded.ctx?.ts ?? null,
                };
              } else {
                // 手动离线粘贴（无网络外层声明）：按上下文联系人优先尝试 PGP 公钥
                const withPgp = contactsRef.current
                  .map((c) => ({ c, armor: extractPgpPublicKey(c.publicKey) }))
                  .filter((x): x is { c: Contact; armor: string } => Boolean(x.armor));
                const ordered = [...withPgp].sort((a, b) =>
                  a.c.id === contextContactId ? -1 : b.c.id === contextContactId ? 1 : 0,
                );
                let fallback: { text: string; contact: Contact | null } | null = null;
                for (const { c, armor } of ordered) {
                  try {
                    const r = await pgp.decryptFrom(asm.binary, armor);
                    const decoded = pgp.decodePgpContext(r.text);
                    if (r.signatureOk) {
                      resolved = {
                        text: decoded.text,
                        contact: c,
                        signatureOk: true,
                        verifiedSenderFpr: normalizeFpr(c.fingerprint),
                        signedMsgId: decoded.ctx?.msgId ?? null,
                        sentAt: decoded.ctx?.ts ?? null,
                      };
                      break;
                    }
                    if (!fallback) fallback = { text: decoded.text, contact: c };
                  } catch {
                    /* 不是发给我们的密文 */
                  }
                }
                if (!resolved) {
                  if (fallback) {
                    // 手动粘贴但验签未通过 → 隔离到未识别消息区（不混入正常聊天）
                    resolved = {
                      text: fallback.text,
                      contact: null,
                      signatureOk: false,
                      verifiedSenderFpr: null,
                      signedMsgId: null,
                      sentAt: null,
                    };
                  } else {
                    const r = await pgp.decryptFrom(asm.binary, null);
                    const decoded = pgp.decodePgpContext(r.text);
                    resolved = {
                      text: decoded.text,
                      contact: null,
                      signatureOk: false,
                      verifiedSenderFpr: null,
                      signedMsgId: null,
                      sentAt: null,
                    };
                  }
                }
              }
            }

            // 稳定去重：除信封 msgId 外，也按签名内稳定 signedMsgId 复检（防改写外层信封 ID 重放）
            const effectiveMsgId = resolved.signedMsgId || msgId;
            const duplicateInDb =
              alreadyExists ||
              (effectiveMsgId !== msgId &&
                (processedControlIdsRef.current.has(effectiveMsgId) ||
                  (await tauri.messageExists(effectiveMsgId, resolved.verifiedSenderFpr, groupId))));

            // P1-09: 先识别文件控制帧——未通过发送者验签的文件清单/分片严禁落入 UnknownView 或暴露 fileKeyB64！
            if (looksLikeFileControlPayload(resolved.text)) {
              if (!resolved.signatureOk || !resolved.verifiedSenderFpr) {
                await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                throw new Error("收到未通过发送者验签的加密文件控制帧（请先添加并核验发送者公钥后再导入）");
              }
            }

            // PigeonFile v1 端到端加密文件控制帧拦截（仅接受密码学验签通过的消息）
            const fileCtrl = resolved.signatureOk ? parseFileControlPayload(resolved.text) : null;
            if (fileCtrl && resolved.verifiedSenderFpr) {
              const senderNorm = normalizeFpr(resolved.verifiedSenderFpr);
              const convKey = groupId
                ? `g:${groupId}`
                : resolved.contact?.id != null
                  ? `c:${resolved.contact.id}`
                  : `p:${senderNorm}`;
              const oooKey = deriveLocalStorageId(senderNorm, fileCtrl.fileId, { conversationKey: convKey });

              if (fileCtrl.kind === "pigeon-file-chunk") {
                if (duplicateInDb) {
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止重复分片确认");
                  }
                  await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止重复分片确认");
                  }
                  setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                  report.duplicates++;
                  continue;
                }
                // P1-10 & NEW5-P0-01: 按发送者 + 会话 + fileId 收集候选清单，并统一通过 AEAD 认证精确匹配归属；
                // 若当前已到清单均无法解开该已验签分片，说明它属于同 fileId 另一份清单尚未到达的在途文件，进入 OOO 缓冲而非错配报错！
                const candidates = [...incomingFilesRef.current.values()].filter(
                  (st) =>
                    st.senderFpr === senderNorm &&
                    st.manifest.fileId === fileCtrl.fileId &&
                    (groupId ? st.groupId === groupId : st.groupId === null),
                );
                const legacyCand = incomingFilesRef.current.get(deriveLocalStorageId(senderNorm, fileCtrl.fileId));
                if (legacyCand && legacyCand.senderFpr === senderNorm && !candidates.includes(legacyCand)) {
                  candidates.push(legacyCand);
                }
                let matchedState: IncomingFileEntry | undefined;
                for (const cand of candidates) {
                  if (
                    cand.manifest.totalChunks !== fileCtrl.totalChunks ||
                    fileCtrl.idx < 0 ||
                    fileCtrl.idx >= cand.manifest.totalChunks
                  ) {
                    continue;
                  }
                  try {
                    decryptFileChunk({
                      fileKey: unb64(cand.manifest.fileKeyB64),
                      fileId: cand.manifest.fileId,
                      idx: fileCtrl.idx,
                      totalChunks: cand.manifest.totalChunks,
                      fileSha256: cand.manifest.sha256,
                      nonceB64: fileCtrl.nonceB64,
                      ctB64: fileCtrl.ctB64,
                    });
                    matchedState = cand;
                    break;
                  } catch {
                    // 尝试下一个候选清单
                  }
                }

                if (matchedState) {
                  if (matchedState.senderFpr !== senderNorm) {
                    throw new Error("文件分片发送者与清单发送者不一致，已拒绝");
                  }
                  await processIncomingFileChunk(matchedState, fileCtrl, {
                    startEpoch: callEpoch,
                    wsEpoch: callWsEpoch,
                    writeToken: callWriteToken,
                  });
                } else {
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止文件分片处理");
                  }
                  // NEW6-P2-01: 若该精确分片指纹（含密文摘要）已在历史终验文件中完成落盘（如重启前丢 ACK 引发晚到重投），
                  // 直接判重确认而不重新写入 OOO 缓冲、不占用字节配额；同 fileId 其他文件 B 的分片摘要完全不同，不受影响！
                  const chunkKey = makeOooChunkKey(fileCtrl);
                  if (completedChunkKeysRef.current.has(`${oooKey}:${chunkKey}`)) {
                    if (!isCallSessionActive()) {
                      throw new Error("会话已锁定或已切换，中止已完成分片判重");
                    }
                    processedControlIdsRef.current.add(effectiveMsgId);
                    processedControlIdsRef.current.add(msgId);
                    await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                    if (!isCallSessionActive()) {
                      throw new Error("会话已锁定或已切换，中止已完成分片判重");
                    }
                    setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                    report.duplicates++;
                    continue;
                  }
                  // NEW2-P0-01 & P0-10 & P0-11 & P1-07 & NEW5-P0-01: 按 ooo_${oooKey}:${idx}:${tag} 独立行持久化每个预清单乱序分片，
                  // 同 fileId 不同清单同片号并发到达同样零覆盖，删除会话竞态自动回滚！
                  const startEpoch = callEpoch;
                  const wsEpoch = callWsEpoch;
                  const startDelGen = convDeleteGenRef.current;
                  const chunkStorageId = `ooo_${oooKey}:${chunkKey}`;
                  const oooContactId = !groupId ? (resolved.contact?.id ?? null) : null;
                  if (!isCallSessionActive() || tombstonedStorageIdsRef.current.has(oooKey)) {
                    throw new Error("会话已锁定或传输已取消，暂不确认乱序分片");
                  }
                  const estBytes = fileCtrl.ctB64.length + fileCtrl.nonceB64.length + 128;
                  const existingEntry = incomingOutOfOrderRef.current.get(oooKey);
                  if (!existingEntry?.chunks.has(chunkKey)) {
                    if (incomingOutOfOrderBytesRef.current + estBytes > MAX_OOO_TOTAL_BYTES) {
                      throw new Error("乱序文件分片缓存已达上限，暂不确认该分片，待清单到达后自动重试");
                    }
                    const encOooPayload = await pqSession.encryptLocalStringWithSession(
                      null,
                      JSON.stringify({ oooKey, chunk: fileCtrl }),
                      "file-transfer",
                    );
                    if (!isCallSessionActive() || tombstonedStorageIdsRef.current.has(oooKey)) {
                      throw new Error("会话在加密乱序分片期间已锁定或取消，暂不确认");
                    }
                    const oooRec: PersistedFileTransfer = {
                      storageId: chunkStorageId,
                      fileId: fileCtrl.fileId,
                      senderFpr: senderNorm,
                      direction: "in",
                      contactId: oooContactId,
                      groupId,
                      status: "pending-ooo",
                      verified: false,
                      payload: encOooPayload,
                      updatedAt: Date.now(),
                    };
                    // 落盘成功前绝不更新内存计数或确认服务端队列（P0-10, P0-11）
                    await tauri.fileTransferUpsert(oooRec, wsEpoch || undefined, callWriteToken ?? undefined);
                    const convDeleted = wasConvDeletedSince(startDelGen, {
                      contactId: oooContactId,
                      senderFpr: senderNorm,
                      groupId,
                    });
                    if (
                      convDeleted ||
                      !isCallSessionActive() ||
                      sessionEpochRef.current !== startEpoch ||
                      tombstonedStorageIdsRef.current.has(oooKey)
                    ) {
                      if (convDeleted || tombstonedStorageIdsRef.current.has(oooKey)) {
                        await tauri.fileTransferDelete(chunkStorageId, wsEpoch || undefined, callWriteToken ?? undefined).catch(() => {});
                      }
                      throw new Error(
                        convDeleted
                          ? "所属会话已删除，乱序分片写入已回滚"
                          : "会话已锁定或传输已取消，乱序分片写入已中止",
                      );
                    }
                    // 并发竞态保护：若写入期间确属该分片的清单已经到达（经 AEAD 确认），直接移交并清理临时 OOO 行
                    let arrivedManifest: IncomingFileEntry | undefined;
                    for (const st of incomingFilesRef.current.values()) {
                      if (
                        st.senderFpr !== senderNorm ||
                        st.manifest.fileId !== fileCtrl.fileId ||
                        (groupId ? st.groupId !== groupId : st.groupId !== null) ||
                        st.manifest.totalChunks !== fileCtrl.totalChunks ||
                        fileCtrl.idx < 0 ||
                        fileCtrl.idx >= st.manifest.totalChunks
                      ) {
                        continue;
                      }
                      try {
                        decryptFileChunk({
                          fileKey: unb64(st.manifest.fileKeyB64),
                          fileId: st.manifest.fileId,
                          idx: fileCtrl.idx,
                          totalChunks: st.manifest.totalChunks,
                          fileSha256: st.manifest.sha256,
                          nonceB64: fileCtrl.nonceB64,
                          ctB64: fileCtrl.ctB64,
                        });
                        arrivedManifest = st;
                        break;
                      } catch {
                        // 不属于该清单
                      }
                    }
                    if (arrivedManifest) {
                      await processIncomingFileChunk(arrivedManifest, fileCtrl, {
                        sourceOooStorageId: chunkStorageId,
                        startEpoch: callEpoch,
                        wsEpoch: callWsEpoch,
                        writeToken: callWriteToken,
                      });
                      if (isCallSessionActive()) {
                        await tauri.fileTransferDelete(chunkStorageId, wsEpoch || undefined, callWriteToken ?? undefined).catch(() => {});
                      }
                    } else {
                      let entry = incomingOutOfOrderRef.current.get(oooKey);
                      if (!entry) {
                        entry = {
                          contactId: oooContactId,
                          groupId,
                          senderFpr: senderNorm,
                          chunks: new Map(),
                        };
                        incomingOutOfOrderRef.current.set(oooKey, entry);
                      }
                      if (!entry.chunks.has(chunkKey)) {
                        entry.chunks.set(chunkKey, { storageId: chunkStorageId, chunk: fileCtrl });
                        incomingOutOfOrderBytesRef.current += estBytes;
                      }
                    }
                  }
                }
                if (!isCallSessionActive()) {
                  throw new Error("会话已锁定或已切换，中止文件分片控制帧去重与确认");
                }
                processedControlIdsRef.current.add(effectiveMsgId);
                processedControlIdsRef.current.add(msgId);
                await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                if (!isCallSessionActive()) {
                  throw new Error("会话已锁定或已切换，中止文件分片控制帧确认");
                }
                setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                report.addedCount++;
                continue;
              }

              if (fileCtrl.kind === "pigeon-file-manifest") {
                // P1-10: 按发送者 + 会话 + 清单摘要派生唯一隔离 storageId，杜绝跨发送者/跨会话/同 ID 清单覆盖
                const storageId = deriveLocalStorageId(senderNorm, fileCtrl.fileId, {
                  conversationKey: convKey,
                  manifestSha256: fileCtrl.sha256,
                });
                const legacyStorageId = deriveLocalStorageId(senderNorm, fileCtrl.fileId);
                // P1-12: 用户主动发起离线重新导入时，解除此前同槽的取消 tombstone，允许无需锁屏即可立即重导
                if (opts.allowInspectDuplicateManifest) {
                  tombstonedStorageIdsRef.current.delete(storageId);
                  tombstonedStorageIdsRef.current.delete(legacyStorageId);
                  tombstonedStorageIdsRef.current.delete(fileCtrl.fileId);
                }
                const emptyInfo: {
                  exists: boolean;
                  size: number;
                  verified?: boolean;
                  plainSize?: number | null;
                  sha256?: string | null;
                } = { exists: false, size: 0, verified: false };
                const existingInfo = await tauri
                  .attachmentInfo(storageId)
                  .catch(() => emptyInfo);
                const legacyInfo =
                  !existingInfo.exists && legacyStorageId !== storageId
                    ? await tauri.attachmentInfo(legacyStorageId).catch(() => emptyInfo)
                    : null;
                // P1-08: 必须具备明确匹配的 plainSize 与 sha256 元信息才可直接跳过；若元信息缺失则必须回读实算完整性核验！
                const existingHasMeta = existingInfo.plainSize != null && Boolean(existingInfo.sha256);
                let existingCompleted =
                  existingInfo.exists &&
                  existingInfo.verified === true &&
                  existingHasMeta &&
                  existingInfo.plainSize === fileCtrl.size &&
                  existingInfo.sha256!.toLowerCase() === fileCtrl.sha256.toLowerCase();
                if (!existingCompleted && existingInfo.exists && existingInfo.verified === true && !existingHasMeta) {
                  existingCompleted = await verifyAssembledFileIntegrity(
                    storageId,
                    fileCtrl.size,
                    fileCtrl.sha256,
                    fileCtrl.totalChunks,
                  ).catch(() => false);
                }
                const legacyHasMeta = Boolean(legacyInfo && legacyInfo.plainSize != null && legacyInfo.sha256);
                let legacyCompleted = Boolean(
                  legacyInfo?.exists &&
                    legacyInfo.verified === true &&
                    legacyHasMeta &&
                    legacyInfo.plainSize === fileCtrl.size &&
                    legacyInfo.sha256!.toLowerCase() === fileCtrl.sha256.toLowerCase(),
                );
                if (!legacyCompleted && legacyInfo?.exists && legacyInfo.verified === true && !legacyHasMeta) {
                  legacyCompleted = await verifyAssembledFileIntegrity(
                    legacyStorageId,
                    fileCtrl.size,
                    fileCtrl.sha256,
                    fileCtrl.totalChunks,
                  ).catch(() => false);
                }
                const completedOnDisk = existingCompleted || legacyCompleted;

                const targetGroupId = groupId;
                const targetContactId = !targetGroupId ? (resolved.contact?.id ?? null) : null;
                const key = targetGroupId ?? String(targetContactId ?? UNKNOWN_KEY);

                if (completedOnDisk) {
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止已完成清单处理");
                  }
                  // NEW6-P2-01: 重复收到已完成文件的清单时，借机按 AEAD 校验精准清理可能残留的同文件晚到 OOO 行并归还配额，绝不触碰同 fileId 其他文件 B
                  if (isCallSessionActive()) {
                    await retireOwnedOooChunksForManifest({
                      senderFpr: senderNorm,
                      contactId: targetContactId,
                      groupId: targetGroupId,
                      manifest: fileCtrl,
                      wsEpoch: callWsEpoch,
                      startEpoch: callEpoch,
                      writeToken: callWriteToken,
                    });
                  }
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止已完成清单确认");
                  }
                  report.duplicates++;
                  report.completedFile = true;
                  await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                  setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                  continue;
                }

                const drainBufferedOoo = async (targetIncoming: IncomingFileEntry) => {
                  const guard = { startEpoch: callEpoch, wsEpoch: callWsEpoch, writeToken: callWriteToken };
                  await drainBufferedOooForKey(targetIncoming, oooKey, guard);
                  if (legacyStorageId !== oooKey) {
                    await drainBufferedOooForKey(targetIncoming, legacyStorageId, guard);
                  }
                };

                // P1-08 & P0-10: 若消息记录已存在但磁盘附件尚未验证完成（例如半成品/中断/首笔日志写失败/排空失败后重发），自愈恢复接收态并排空 OOO 分片
                if (duplicateInDb) {
                  const existingActive =
                    incomingFilesRef.current.get(storageId) ??
                    incomingFilesRef.current.get(legacyStorageId);
                  const hasPendingOoo =
                    (incomingOutOfOrderRef.current.get(oooKey)?.chunks.size ?? 0) > 0 ||
                    (legacyStorageId !== oooKey && (incomingOutOfOrderRef.current.get(legacyStorageId)?.chunks.size ?? 0) > 0);
                  const activeBypassTask = existingActive
                    ? bypassDownloadsInFlightRef.current.get(existingActive.storageId)
                    : undefined;
                  const activeBypassOnCurrentConn = Boolean(
                    activeBypassTask &&
                      (activeBypassTask.client === null ||
                        (activeBypassTask.client === relayClientRef.current &&
                          activeBypassTask.connGen === (relayClientRef.current?.getConnectionGen() ?? -1))),
                  );
                  const needsBypassRestart = Boolean(
                    existingActive &&
                    existingActive.manifest.blobBypass &&
                    opts.channel === "relay" &&
                    !existingActive.completed &&
                    !activeBypassOnCurrentConn,
                  );
                  if (opts.allowInspectDuplicateManifest || !existingActive || hasPendingOoo || needsBypassRestart) {
                    const resumeStorageId = existingActive?.storageId ?? storageId;
                    let activeState = existingActive;
                    if (!activeState) {
                      let existingMsgRow = (messagesRef.current[key] ?? []).find(
                        (m) => m.msgId === effectiveMsgId || m.msgId === msgId,
                      );
                      let recoveredDbMsg: Message | null = null;
                      const startEpoch = callEpoch;
                      const wsEpoch = callWsEpoch;
                      // NEW6-P1-02: 若内存尚未包含该消息描述符，必须可靠读回数据库消息并同步发布到 UI；
                      // 读库失败或找不到匹配记录时严禁吞错写入 msgId=0 或误发 ACK，保持可重试！
                      if (!existingMsgRow) {
                        if (!isCallSessionActive()) {
                          throw new Error("会话已锁定，无法恢复文件消息记录");
                        }
                        const dbMsgs = targetGroupId
                          ? await tauri.messagesListByGroup(targetGroupId)
                          : await tauri.messagesList(targetContactId);
                        const found = dbMsgs.find((m) => m.msgId === effectiveMsgId || m.msgId === msgId);
                        if (!found) {
                          throw new Error("未能从本地消息表读回已落盘的文件消息，已暂缓确认待重试");
                        }
                        recoveredDbMsg = await decryptMessageRow(found);
                        existingMsgRow = recoveredDbMsg;
                      }
                      // 尝试恢复此前已落盘的 receivedIndices / consumedOooStorageIds / seenChunkKeys / sourceRelayUrl，避免续传时覆盖归零
                      const restoredIndices = new Set<number>();
                      const restoredConsumedOoo = new Set<string>();
                      const restoredSeenChunkKeys = new Set<string>();
                      let restoredSourceRelayUrl: string | undefined;
                      if (isCallSessionActive()) {
                        try {
                          const persisted = await tauri.fileTransferList();
                          const prevRec = persisted.find((r) => r.storageId === resumeStorageId && r.direction === "in" && !r.verified);
                          if (prevRec) {
                            const prevPlain = await pqSession.decryptLocalStringWithSession(
                              null,
                              prevRec.payload,
                              "file-transfer",
                              { allowLegacyPlaintext: true },
                            );
                            const prevData = JSON.parse(prevPlain) as {
                              receivedIndices?: number[];
                              consumedOooStorageIds?: string[];
                              seenChunkKeys?: string[];
                              sourceRelayUrl?: string;
                            };
                            if (Array.isArray(prevData?.receivedIndices)) {
                              for (const idx of prevData.receivedIndices) restoredIndices.add(idx);
                            }
                            if (Array.isArray(prevData?.consumedOooStorageIds)) {
                              for (const cid of prevData.consumedOooStorageIds) {
                                if (typeof cid === "string" && cid) restoredConsumedOoo.add(cid);
                              }
                            }
                            if (Array.isArray(prevData?.seenChunkKeys)) {
                              for (const ck of prevData.seenChunkKeys) {
                                if (typeof ck === "string" && ck) restoredSeenChunkKeys.add(ck);
                              }
                            }
                            if (typeof prevData?.sourceRelayUrl === "string" && prevData.sourceRelayUrl) {
                              restoredSourceRelayUrl = prevData.sourceRelayUrl;
                            }
                          }
                        } catch {
                          // 忽略不可读或精简替身
                        }
                      }
                      const resolvedSourceRelayUrl =
                        (opts.sourceRelayUrl ? normalizeRelayUrl(opts.sourceRelayUrl, { allowInsecure: true }) : undefined) ??
                        restoredSourceRelayUrl ??
                        (opts.channel === "relay" && relayUrlRef.current
                          ? normalizeRelayUrl(relayUrlRef.current, { allowInsecure: true })
                          : undefined);
                      const resumedState: IncomingFileEntry = {
                        storageId: resumeStorageId,
                        manifest: fileCtrl,
                        senderFpr: senderNorm,
                        receivedIndices: restoredIndices,
                        consumedOooStorageIds: restoredConsumedOoo,
                        seenChunkKeys: restoredSeenChunkKeys,
                        msgId: existingMsgRow.id,
                        msgKey: key,
                        contactId: targetContactId,
                        groupId: targetGroupId,
                        ...(resolvedSourceRelayUrl ? { sourceRelayUrl: resolvedSourceRelayUrl } : {}),
                        sessionEpoch: startEpoch,
                        writeToken: callWriteToken,
                      };
                      await persistIncomingTransfer(resumedState, "receiving", false, {
                        startEpoch,
                        wsEpoch,
                        writeToken: callWriteToken,
                      });
                      if (!isCallSessionActive()) {
                        throw new Error("会话已锁定，中止恢复文件接收态");
                      }
                      if (recoveredDbMsg) {
                        const msgToAdd = recoveredDbMsg;
                        const curRef = messagesRef.current[key] ?? [];
                        if (!curRef.some((x) => x.id === msgToAdd.id || x.msgId === msgToAdd.msgId)) {
                          messagesRef.current = {
                            ...messagesRef.current,
                            [key]: upsertSortedMessage(curRef, msgToAdd),
                          };
                        }
                        setMessages((m) => {
                          const list = m[key] ?? [];
                          if (list.some((x) => x.id === msgToAdd.id || x.msgId === msgToAdd.msgId)) return m;
                          return { ...m, [key]: upsertSortedMessage(list, msgToAdd) };
                        });
                      }
                      incomingFilesRef.current.set(resumeStorageId, resumedState);
                      activeState = resumedState;
                      updateFileTransfer(resumeStorageId, {
                        initial: {
                          fileId: fileCtrl.fileId,
                          storageId: resumeStorageId,
                          name: fileCtrl.name,
                          mime: fileCtrl.mime,
                          size: fileCtrl.size,
                          direction: "in",
                          completedChunks: restoredIndices.size,
                          totalChunks: fileCtrl.totalChunks,
                          stage: restoredIndices.size >= fileCtrl.totalChunks ? "verifying" : "transferring",
                          status: "receiving",
                          canRetryDownload: Boolean(fileCtrl.blobBypass),
                          error: null,
                        },
                      });
                    }
                    if (activeState) {
                      await drainBufferedOoo(activeState);
                      if (
                        activeState.manifest.blobBypass &&
                        opts.channel === "relay" &&
                        !activeState.completed
                      ) {
                        // I-7: 重复清单恢复同样统一进入有界调度器，避免并发突破上限
                        enqueueIncomingBlobBypassDownload(activeState, {
                          startEpoch: callEpoch,
                          wsEpoch: callWsEpoch,
                          writeToken: callWriteToken,
                        });
                      }
                    }
                    if (!isCallSessionActive()) {
                      throw new Error("会话已锁定或已切换，中止恢复清单确认");
                    }
                    if (opts.allowInspectDuplicateManifest) {
                      report.duplicateManifest = {
                        fileId: fileCtrl.fileId,
                        storageId: resumeStorageId,
                        senderFpr: senderNorm,
                        manifest: fileCtrl,
                        contactId: targetContactId,
                        groupId: targetGroupId,
                      };
                    } else {
                      report.addedCount++;
                    }
                    await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                    setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                    continue;
                  }
                  if (!isCallSessionActive()) {
                    throw new Error("会话已锁定或已切换，中止重复清单确认");
                  }
                  report.duplicates++;
                  await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                  setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                  continue;
                }

                const startEpoch = callEpoch;
                const wsEpoch = callWsEpoch;
                const startDelGen = convDeleteGenRef.current;
                if (!isCallSessionActive()) {
                  throw new Error("会话已锁定，拒绝保存文件清单");
                }
                // P0-10: 若此前在写 messageAdd 前中断并留存了同槽接收进度，保留已有 receivedIndices / consumedOooStorageIds / seenChunkKeys
                const prevInMem = incomingFilesRef.current.get(storageId);
                const initialIndices = new Set<number>(prevInMem ? prevInMem.receivedIndices : []);
                const initialConsumedOoo = new Set<string>(prevInMem ? prevInMem.consumedOooStorageIds : []);
                const initialSeenChunkKeys = new Set<string>(prevInMem ? prevInMem.seenChunkKeys : []);
                const incomingSourceRelayUrl =
                  (opts.sourceRelayUrl ? normalizeRelayUrl(opts.sourceRelayUrl, { allowInsecure: true }) : undefined) ??
                  prevInMem?.sourceRelayUrl ??
                  (opts.channel === "relay" && relayUrlRef.current
                    ? normalizeRelayUrl(relayUrlRef.current, { allowInsecure: true })
                    : undefined);
                const incomingState: IncomingFileEntry = {
                  storageId,
                  manifest: fileCtrl,
                  senderFpr: senderNorm,
                  receivedIndices: initialIndices,
                  consumedOooStorageIds: initialConsumedOoo,
                  seenChunkKeys: initialSeenChunkKeys,
                  msgId: 0,
                  msgKey: key,
                  contactId: targetContactId,
                  groupId: targetGroupId,
                  ...(incomingSourceRelayUrl ? { sourceRelayUrl: incomingSourceRelayUrl } : {}),
                  sessionEpoch: startEpoch,
                  writeToken: callWriteToken,
                };
                await persistIncomingTransfer(incomingState, "receiving", false, {
                  startEpoch,
                  wsEpoch,
                  writeToken: callWriteToken,
                });

                const descBody = encodeAttachmentMessage({
                  fileId: fileCtrl.fileId,
                  storageId,
                  name: fileCtrl.name,
                  mime: fileCtrl.mime,
                  size: fileCtrl.size,
                  sha256: fileCtrl.sha256,
                  totalChunks: fileCtrl.totalChunks,
                  caption: fileCtrl.caption,
                });
                const encryptedDescBody = await encryptMessageBody(descBody);
                if (!isCallSessionActive()) {
                  throw new Error("会话在加密文件消息期间已锁定，中止入库");
                }
                const effectiveCreatedAt = resolveInboundMessageTimestamp({
                  signedTs: resolved.signatureOk ? resolved.sentAt : null,
                  serverQueuedAt: opts.serverQueuedAt ?? null,
                  receivedAt: Date.now(),
                  isNetwork: opts.channel === "relay" || opts.channel === "room",
                });
                let savedMsg: Message;
                try {
                  const insertRes = await tauri.messageAddIfAbsent(
                    {
                      contactId: targetContactId,
                      groupId: targetGroupId,
                      direction: "in",
                      body: encryptedDescBody,
                      msgId: effectiveMsgId,
                      blocks: [],
                      signatureOk: true,
                      status: "local",
                      senderFpr: senderNorm,
                      channel: opts.channel ?? "offline",
                      createdAt: effectiveCreatedAt,
                    },
                    callWsEpoch || undefined,
                    callWriteToken ?? undefined,
                  );
                  savedMsg = insertRes.message;
                } catch (addErr) {
                  if (isCallSessionActive()) {
                    await tauri.fileTransferDelete(storageId, wsEpoch || undefined, callWriteToken ?? undefined).catch(() => {});
                  }
                  throw addErr;
                }
                if (
                  !isCallSessionActive() ||
                  tombstonedStorageIdsRef.current.has(storageId) ||
                  wasConvDeletedSince(startDelGen, {
                    contactId: targetContactId,
                    senderFpr: senderNorm,
                    groupId: targetGroupId,
                  })
                ) {
                  throw new Error("会话在写入文件消息期间已锁定或已删除，中止提交与 ACK");
                }
                const msg = { ...savedMsg, body: descBody };
                incomingState.msgId = msg.id;
                // NEW3-P0-03: 绝不吞掉第二次 persistIncomingTransfer 的任何拒绝异常（含后端工作区代次/版本冲突、锁屏或存储失败），
                // 确保拒绝写入时不会更新 UI 为 receiving、不会计入 addedCount，也不会向服务端发送 ACK！
                await persistIncomingTransfer(incomingState, "receiving", false, {
                  startEpoch,
                  wsEpoch,
                  writeToken: callWriteToken,
                });
                if (!isCallSessionActive() || tombstonedStorageIdsRef.current.has(storageId)) {
                  throw new Error("会话在同步文件消息元信息期间已锁定，中止状态更新与 ACK");
                }
                await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
                if (!isCallSessionActive() || tombstonedStorageIdsRef.current.has(storageId)) {
                  throw new Error("会话在提交文件清单前已锁定，中止状态更新与 ACK");
                }
                setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
                upsertMessageInState(key, msg);

                incomingFilesRef.current.set(storageId, incomingState);
                updateFileTransfer(storageId, {
                  initial: {
                    fileId: fileCtrl.fileId,
                    storageId,
                    name: fileCtrl.name,
                    mime: fileCtrl.mime,
                    size: fileCtrl.size,
                    direction: "in",
                    completedChunks: initialIndices.size,
                    totalChunks: fileCtrl.totalChunks,
                    stage: initialIndices.size >= fileCtrl.totalChunks ? "verifying" : "transferring",
                    status: "receiving",
                    canRetryDownload: Boolean(fileCtrl.blobBypass),
                    error: null,
                  },
                });
                report.manifestAdded = {
                  fileId: fileCtrl.fileId,
                  storageId,
                  senderFpr: senderNorm,
                  name: fileCtrl.name,
                  totalChunks: fileCtrl.totalChunks,
                };

                // 刷新先于清单到达的持久化乱序分片并逐片成功后清理 pending-ooo 记录
                await drainBufferedOoo(incomingState);
                if (!isCallSessionActive()) {
                  throw new Error("会话在排空乱序分片期间已锁定，中止 ACK");
                }

                // 若清单携带经发件人端到端签名的加密大对象旁路指针（R2 / 磁盘 PGB1 容器），启动可取消/可恢复/受槽锁保护的下载与终验流程
                if (
                  fileCtrl.blobBypass &&
                  opts.channel === "relay" &&
                  incomingState.receivedIndices.size < fileCtrl.totalChunks
                ) {
                  enqueueIncomingBlobBypassDownload(incomingState, {
                    startEpoch: callEpoch,
                    wsEpoch: callWsEpoch,
                    writeToken: callWriteToken,
                  });
                }

                report.addedCount++;
                const isOpenFile =
                  (currentViewRef.current?.type === "chat" && !targetGroupId && currentViewRef.current.contactId === targetContactId) ||
                  (currentViewRef.current?.type === "group" && targetGroupId && currentViewRef.current.groupId === targetGroupId);
                if (!isOpenFile) {
                  toast(
                    `收到来自「${groupsById.get(targetGroupId ?? "")?.name ?? resolved.contact?.name ?? "联系人"}」的文件：${fileCtrl.name}`,
                    "info",
                  );
                }
                void notifyNewEncryptedMessage({
                  convKey: targetGroupId ? `group:${targetGroupId}` : `chat:${targetContactId ?? UNKNOWN_KEY}`,
                  enabled: settingsRef.current.desktopNotifications !== false,
                  unlocked: unlockedRef.current,
                  isActiveOpen: Boolean(isOpenFile),
                });
                continue;
              }
            }

            // Signal 风格端到端加密已读回执控制帧拦截（严禁写入聊天记录或 UnknownView，也不触发通知/自同步；
            // 先可靠落盘再标记 controlConsumed，确保中继/房间能正常 ACK 且避免 64 槽队头阻塞）
            if (looksLikeReadReceiptPayload(resolved.text)) {
              if (!isCallSessionActive()) {
                throw new Error("会话已锁定或已切换，中止已读回执处理");
              }
              await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
              if (!isCallSessionActive()) {
                throw new Error("会话已锁定或已切换，中止已读回执处理");
              }
              setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
              if (resolved.signatureOk && resolved.verifiedSenderFpr && !groupId && resolved.contact) {
                const rcpt = parseReadReceiptPayload(resolved.text);
                if (rcpt) {
                  const targetKey = String(resolved.contact.id);
                  const idSet = new Set(rcpt.msgIds);
                  const existingList = messagesRef.current[targetKey] ?? [];
                  const toAdvance = existingList.filter(
                    (m) => m.direction === "out" && idSet.has(m.msgId) && canAdvanceToRead(m.status),
                  );
                  if (toAdvance.length > 0) {
                    const advanceIds = new Set<number>();
                    try {
                      for (const item of toAdvance) {
                        await tauri.messageSetStatus(
                          item.id,
                          "read",
                          callWsEpoch || undefined,
                          callWriteToken ?? undefined,
                        );
                        if (!isCallSessionActive()) {
                          throw new Error("会话已锁定或已切换，中止已读回执提交");
                        }
                        advanceIds.add(item.id);
                        // Round-6/7 Minor 2: 每条已读落盘后即刻同步更新 messagesRef，并在 finally 按原会话提交已成功项至 React 状态
                        messagesRef.current = {
                          ...messagesRef.current,
                          [targetKey]: (messagesRef.current[targetKey] ?? []).map((m) =>
                            m.id === item.id ? { ...m, status: "read" } : m,
                          ),
                        };
                      }
                    } finally {
                      if (advanceIds.size > 0 && isCallSessionActive()) {
                        setMessages((prev) => ({
                          ...prev,
                          [targetKey]: (prev[targetKey] ?? []).map((m) =>
                            advanceIds.has(m.id) ? { ...m, status: "read" } : m,
                          ),
                        }));
                      }
                    }
                  }
                }
              }
              processedControlIdsRef.current.add(msgId);
              processedControlIdsRef.current.add(effectiveMsgId);
              report.controlConsumed = (report.controlConsumed ?? 0) + 1;
              continue;
            }

            if (duplicateInDb) {
              if (!isCallSessionActive()) {
                throw new Error("会话已锁定或已切换，中止重复消息确认");
              }
              await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
              if (!isCallSessionActive()) {
                throw new Error("会话已锁定或已切换，中止重复消息确认");
              }
              setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
              report.duplicates++;
              continue;
            }

            if (!isCallSessionActive()) {
              throw new Error("会话已锁定或已切换，中止消息入库");
            }
            // 未验签消息绝不进入正常私聊/群聊，强制隔离到 UNKNOWN_KEY
            const targetGroupId = resolved.signatureOk ? groupId : null;
            const targetContactId = resolved.signatureOk && !targetGroupId ? (resolved.contact?.id ?? null) : null;
            const encryptedTextBody = await encryptMessageBody(resolved.text);
            if (!isCallSessionActive()) {
              throw new Error("会话已锁定或已切换，中止消息入库");
            }
            const effectiveCreatedAt = resolveInboundMessageTimestamp({
              signedTs: resolved.signatureOk ? resolved.sentAt : null,
              serverQueuedAt: opts.serverQueuedAt ?? null,
              receivedAt: Date.now(),
              isNetwork: opts.channel === "relay" || opts.channel === "room",
            });
            const insertRes = await tauri.messageAddIfAbsent(
              {
                contactId: targetContactId,
                groupId: targetGroupId,
                direction: "in",
                body: encryptedTextBody,
                msgId: effectiveMsgId,
                blocks: [],
                signatureOk: resolved.signatureOk,
                status: "local",
                // 权威归属：仅使用密码学验签后的发送者指纹，绝不盲信网络外层 from（P0-3）
                senderFpr: resolved.verifiedSenderFpr,
                channel: opts.channel ?? "offline",
                createdAt: effectiveCreatedAt,
              },
              callWsEpoch || undefined,
              callWriteToken ?? undefined,
            );
            if (!isCallSessionActive()) {
              throw new Error("会话已锁定或已切换，中止消息状态提交");
            }
            const msg = { ...insertRes.message, body: resolved.text };
            await tauri.partialDelete(msgId, callWsEpoch || undefined, callWriteToken ?? undefined);
            if (!isCallSessionActive()) {
              throw new Error("会话已锁定或已切换，中止消息状态提交");
            }
            setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
            if (insertRes.inserted) {
              const key = targetGroupId ?? String(targetContactId ?? UNKNOWN_KEY);
              upsertMessageInState(key, msg);
              report.addedCount++;
            } else {
              report.duplicates++;
              continue;
            }

            const isOpenText =
              (currentViewRef.current?.type === "chat" && !targetGroupId && currentViewRef.current.contactId === targetContactId) ||
              (currentViewRef.current?.type === "group" && targetGroupId && currentViewRef.current.groupId === targetGroupId);
            if (!isOpenText) {
              toast(
                `收到来自「${groupsById.get(targetGroupId ?? "")?.name ?? resolved.contact?.name ?? "未知/待核验发送者"}」的消息`,
                resolved.signatureOk ? "info" : "error",
              );
            }
            if (resolved.signatureOk) {
              void notifyNewEncryptedMessage({
                convKey: targetGroupId ? `group:${targetGroupId}` : `chat:${targetContactId ?? UNKNOWN_KEY}`,
                enabled: settingsRef.current.desktopNotifications !== false,
                unlocked: unlockedRef.current,
                isActiveOpen: Boolean(isOpenText),
              });
            }
          } catch (e) {
            if (e instanceof MissingSenderKeyError) {
              if (e.kind === "bundle") report.missingSenderBundle = true;
              else report.missingSenderKey = true;
            }
            const errMsg = e instanceof Error ? e.message : String(e);
            if (/上下文不匹配|缺少签名上下文|不含本机指纹|不在该群聊|发送者与外层声明不一致|与信封不一致/i.test(errMsg)) {
              report.permanentReject = true;
            }
            report.errors.push(`消息 ${msgId} 校验或解密失败：${errMsg}`);
          }
        } else {
          if (opts.requireContext && Object.keys(received).length === 0 && corruptIdx.length > 0) {
            report.permanentReject = true;
            report.errors.push(`消息 ${msgId} 全部密文块校验和损坏，已隔离`);
            continue;
          }
          await tauri.partialUpsert(
            upserted,
            callWsEpoch || undefined,
            callWriteToken ?? undefined,
          );
          setPartials((ps) => [...ps.filter((p) => p.msgId !== msgId), upserted]);
          report.progress.push({
            msgId,
            have: Object.keys(received).length,
            total,
            missing: asm.missing,
            corrupt: corruptIdx.filter((i) => !received[String(i)]).sort((a, b) => a - b),
          });
        }
      }
      return report;
    },
    [
      decryptMessageRow,
      drainBufferedOooForKey,
      encryptMessageBody,
      openSealV2Message,
      persistIncomingTransfer,
      processIncomingFileChunk,
      retireOwnedOooChunksForManifest,
      roomFetch,
      enqueueIncomingBlobBypassDownload,
      startIncomingBlobBypassDownload,
      toast,
      updateFileTransfer,
      upsertMessageInState,
      verifyAssembledFileIntegrity,
      wasConvDeletedSince,
    ],
  );

  const receivePaste = useCallback(
    (text: string, contextContactId: number | null) => receivePasteInternal(text, contextContactId),
    [receivePasteInternal],
  );

  const handleNetworkMessage = useCallback(
    async (
      from: string,
      groupId: string | null,
      outerMsgId: string,
      blocks: string[],
      queueId?: number,
      binding?: {
        client?: RelayClient | null;
        connGen?: number;
        startEpoch?: number;
        writeToken?: number | null;
        attempt?: number;
        queuedAt?: number;
      },
    ) => {
      // NEW8-P1-01: 投递入口即绑定发起会话代次、写令牌、连接代次与具体 RelayClient 实例，杜绝跨锁屏/重连后旧回调向新 WebSocket 误发 ACK！
      const startEpoch = binding?.startEpoch ?? sessionEpochRef.current;
      const writeToken = binding?.writeToken !== undefined ? binding.writeToken : activeWriteTokenRef.current;
      const boundClient = binding?.client ?? relayClientRef.current;
      const startConnGen = binding?.connGen ?? boundClient?.getConnectionGen() ?? -1;
      const attempt = binding?.attempt ?? 0;
      const queuedAt = binding?.queuedAt;
      const isSameSessionAndClient = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady() &&
        !!boundClient &&
        relayClientRef.current === boundClient &&
        boundClient.getConnectionGen() === startConnGen;
      if (!isSameSessionAndClient()) {
        return;
      }
      const text = blocks.join("\n\n");
      const normFrom = normalizeFpr(from);
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);

      const bufferAndFetch = (needsBundle: boolean): boolean => {
        if (!isSameSessionAndClient() || !boundClient) return false;
        if (attempt >= MAX_PENDING_RELAY_REPLAY_ATTEMPTS) return false;
        const buffered = enqueuePendingRelayMessage({
          from: normFrom,
          groupId,
          outerMsgId,
          blocks,
          queueId,
          queuedAt,
          client: boundClient,
          connGen: startConnGen,
          startEpoch,
          writeToken,
          needsBundle,
          attempts: attempt,
        });
        const existingContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
        if (!existingContact || (needsBundle && !parseContactBundle(existingContact))) {
          requestRelayKeyLookupOnce(boundClient, startConnGen, normFrom);
        }
        return buffered;
      };

      let report: ReceiveReport;
      if (groupId) {
        const group = groupsRef.current.find((g) => g.id === groupId);
        if (!group) {
          // 中继上线后同步下发 group_state 与离线消息；群状态异步落库前先暂存，待 handleGroupState 落库后自动重放
          bufferAndFetch(false);
          return;
        }
        const senderContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
        if (!senderContact) {
          bufferAndFetch(false);
          return;
        }
        const sourceRelayUrl = boundClient?.url
          ? normalizeRelayUrl(boundClient.url, { allowInsecure: true })
          : null;
        // P1-16: 经典中继群聊强制校验签名上下文与外层 msgId 绑定
        report = await receivePasteInternal(text, null, {
          senderFpr: normFrom,
          groupId,
          roomId: `relay-group:${groupId}`,
          expectedOuterMsgId: outerMsgId || null,
          requireContext: true,
          expectedSessionEpoch: startEpoch,
          expectedWriteToken: writeToken,
          channel: "relay",
          serverQueuedAt: queuedAt ?? null,
          sourceRelayUrl,
        });
      } else {
        const contact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
        if (!contact) {
          // 接收方尚未缓存发送者公钥：暂存消息并补拉 keyLookup，回包自动加人后立即重放解密与 ACK
          bufferAndFetch(false);
          return;
        }
        const sourceRelayUrl = boundClient?.url
          ? normalizeRelayUrl(boundClient.url, { allowInsecure: true })
          : null;
        // P1-16: 经典中继私聊同样绑定稳定会话域与外层 msgId，防跨会话重放
        report = await receivePasteInternal(text, contact.id, {
          senderFpr: normFrom,
          groupId: null,
          roomId: myFpr ? relayDmContextId(myFpr, normFrom) : null,
          expectedOuterMsgId: outerMsgId || null,
          requireContext: Boolean(myFpr),
          expectedSessionEpoch: startEpoch,
          expectedWriteToken: writeToken,
          channel: "relay",
          serverQueuedAt: queuedAt ?? null,
          sourceRelayUrl,
        });
      }
      // NEW8-P1-01: 异步解析完成后必须复核仍处原会话、仍已解锁且仍为原 RelayClient 实例及连接代次，绝不跨会话/跨连接 ACK 或写隔离消息！
      if (!isSameSessionAndClient()) return;

      // 若联系人本地仅有经典 PGP 公钥而收到抗量子 SealV2 消息，补拉密钥束升级后立即在同连接内重放
      if ((report.missingSenderBundle || report.missingSenderKey) && !report.permanentReject) {
        if (bufferAndFetch(Boolean(report.missingSenderBundle))) {
          return;
        }
      }

      // P0-11 & NEW-P1-02:
      // - 持久化成功或确认去重且零错误 -> ACK 删除队列项；
      // - 永久协议不兼容或不可解析损坏帧（noBlocks / permanentReject）-> 持久化隔离记录到「未知/隔离消息」后再 ACK，防 64 槽队头阻塞且无静默丢信；
      // - 瞬时错误（缺钥、锁屏、磁盘故障、乱序满）-> 绝不 ACK，保留服务端队列等待重试，同时给出可见错误提示。
      if (typeof queueId === "number") {
        if (
          report.errors.length === 0 &&
          !report.noBlocks &&
          (report.addedCount > 0 || report.duplicates > 0 || (report.controlConsumed ?? 0) > 0)
        ) {
          boundClient?.ack([queueId]);
        } else if (report.permanentReject || report.noBlocks) {
          const reason = report.noBlocks
            ? "收到无法解析的损坏或非标准中继帧"
            : (report.errors[0] ?? "协议不兼容或安全上下文校验未通过");
          if (isSameSessionAndClient()) {
            const quarantineId = `quarantine:${outerMsgId || queueId}`;
            try {
              const exists = await tauri.messageExists(quarantineId, null, null);
              if (!isSameSessionAndClient()) return;
              if (!exists) {
                const bodyText = `[已隔离中继消息] 发送声明 ${normFrom.slice(0, 12) || "未知"} · ${reason}`;
                const encQBody = await encryptMessageBody(bodyText);
                if (!isSameSessionAndClient()) return;
                const savedQ = await tauri.messageAdd(
                  {
                    contactId: null,
                    groupId: null,
                    direction: "in",
                    body: encQBody,
                    msgId: quarantineId,
                    // NEW-P1-02: 保留原始密文块供后续手动解密/取证恢复，避免隔离后原密文不可追溯
                    blocks: blocks.slice(0, 512),
                    signatureOk: false,
                    status: "local",
                    senderFpr: null,
                    channel: "relay",
                    createdAt: resolveInboundMessageTimestamp({
                      signedTs: null,
                      serverQueuedAt: queuedAt ?? null,
                      receivedAt: Date.now(),
                      isNetwork: true,
                    }),
                  },
                  workspaceEpochRef.current || undefined,
                  writeToken ?? undefined,
                );
                if (!isSameSessionAndClient()) return;
                const qMsg = { ...savedQ, body: bodyText };
                upsertMessageInState(UNKNOWN_KEY, qMsg);
              }
              toast(`已隔离一条异常中继消息：${reason}`, "error");
              boundClient?.ack([queueId]);
            } catch {
              // 隔离记录写盘失败时不 ACK，等待下次重试
            }
          }
        } else if (report.errors.length > 0) {
          toast(report.errors[0], "error");
        }
      }
    },
    [
      encryptMessageBody,
      enqueuePendingRelayMessage,
      isLocalCryptoReady,
      receivePasteInternal,
      requestRelayKeyLookupOnce,
      toast,
      upsertMessageInState,
    ],
  );
  handleNetworkMessageRef.current = handleNetworkMessage;

  const insertMessageSorted = useCallback((key: string, msg: Message) => {
    const isSameMsg = (x: Message) => {
      if (x.id === msg.id) return true;
      if (!msg.msgId || x.msgId !== msg.msgId || x.direction !== msg.direction) return false;
      if (msg.groupId && msg.direction === "in") {
        return normalizeFpr(x.senderFpr) === normalizeFpr(msg.senderFpr);
      }
      return true;
    };
    const prevList = messagesRef.current[key] ?? [];
    if (prevList.some(isSameMsg)) return;
    const nextList = upsertSortedMessage(prevList, msg);
    messagesRef.current = { ...messagesRef.current, [key]: nextList };
    setMessages((m) => {
      const cur = m[key] ?? [];
      if (cur.some(isSameMsg)) return m;
      return { ...m, [key]: upsertSortedMessage(cur, msg) };
    });
  }, []);

  /** P1-14: 按 (originDeviceId:fileId) 从内存或持久化加密 file_transfers 恢复可续传同步小图检查点 */
  const restoreSyncImageCheckpoint = useCallback(
    async (
      key: string,
      originDeviceId: string,
      fileId: string,
      guard: { isCurrent: () => boolean; wsEpoch: string; writeToken: number | null },
    ) => {
      const existing = incomingSyncImagesRef.current.get(key);
      if (existing) return existing;
      try {
        const persisted = await tauri.fileTransferList();
        if (!guard.isCurrent()) return undefined;
        for (const rec of persisted) {
          if (rec.status !== "sync-receiving" || rec.verified || rec.fileId !== fileId) continue;
          try {
            const plainJson = await pqSession.decryptLocalStringWithSession(null, rec.payload, "file-transfer", {
              allowLegacyPlaintext: false,
            });
            if (!guard.isCurrent()) return undefined;
            const data = JSON.parse(plainJson) as {
              kind?: string;
              originDeviceId?: string;
              fileId?: string;
              localStorageId?: string;
              fileKeyB64?: string;
              meta?: SyncOutAttachmentPayload["attachment"];
              receivedChunks?: number[];
              peerFpr?: string | null;
            };
            if (
              data?.kind === "sync-image" &&
              data.originDeviceId === originDeviceId &&
              data.fileId === fileId &&
              data.localStorageId &&
              data.fileKeyB64 &&
              data.meta
            ) {
              const candidate = {
                originDeviceId: data.originDeviceId,
                fileId: data.fileId,
                localStorageId: data.localStorageId,
                fileKey: unb64(data.fileKeyB64),
                meta: data.meta,
                receivedChunks: new Set<number>(Array.isArray(data.receivedChunks) ? data.receivedChunks : []),
                contactId: rec.contactId,
                groupId: rec.groupId,
                peerFpr: data.peerFpr ?? null,
              };
              if (!isSyncImageOwnerAlive(candidate)) {
                zeroizeBytes(candidate.fileKey);
                await tauri
                  .fileTransferDelete(rec.storageId, guard.wsEpoch || undefined, guard.writeToken ?? undefined)
                  .catch(() => {});
                await tauri
                  .attachmentDelete(candidate.localStorageId, guard.wsEpoch || undefined, guard.writeToken ?? undefined)
                  .catch(() => {});
                return null;
              }
              if (!incomingSyncImagesRef.current.has(key)) {
                incomingSyncImagesRef.current.set(key, candidate);
              } else {
                zeroizeBytes(candidate.fileKey);
              }
              return incomingSyncImagesRef.current.get(key);
            }
          } catch {
            // 忽略无法解析的非匹配条目
          }
        }
      } catch {
        // 列表接口不可用时返回 undefined
      }
      return undefined;
    },
    [isSyncImageOwnerAlive],
  );

  const finalizeSyncImageChunk = useCallback(
    async (
      chunkPayload: SyncImgChunkPayload,
      queueId: number | undefined,
      isCurrent: () => boolean,
      boundClient: RelayClient,
      wsEpoch: string,
      writeToken: number | null,
      skipLock = false,
    ) => {
      const key = `${chunkPayload.originDeviceId}:${chunkPayload.fileId}`;
      const run = async () => {
        if (settingsRef.current.syncSmallImages === false) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        // P1-15: 命中删除墓碑立即丢弃并确认，绝不缓存或重建已删会话的附件
        if (
          tombstonedStorageIdsRef.current.has(key) ||
          tombstonedStorageIdsRef.current.has(chunkPayload.storageKey) ||
          tombstonedStorageIdsRef.current.has(chunkPayload.fileId)
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        // P1-14: 在按传输串行锁内从内存或持久化加密 file_transfers 恢复检查点
        const restored = await restoreSyncImageCheckpoint(key, chunkPayload.originDeviceId, chunkPayload.fileId, {
          isCurrent,
          wsEpoch,
          writeToken,
        });
        if (!isCurrent()) return;
        if (restored === null) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        const state = restored;
        if (
          tombstonedStorageIdsRef.current.has(key) ||
          tombstonedStorageIdsRef.current.has(chunkPayload.storageKey) ||
          tombstonedStorageIdsRef.current.has(chunkPayload.fileId)
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        if (!state) {
          // 清单尚未到达：在全局 2 MiB + 16 文件上限内暂存，待清单到达后重放并 ACK
          const existingList = pendingSyncImgChunksRef.current.get(key);
          const estBytes = Math.ceil((chunkPayload.ctB64.length * 3) / 4);
          if (
            (!existingList && pendingSyncImgChunksRef.current.size >= MAX_INFLIGHT_SYNC_IMAGES) ||
            pendingSyncImgBytesRef.current + estBytes > MAX_INLINE_SYNC_IMAGE_BYTES * 2
          ) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          const list = existingList ?? [];
          if (list.some((x) => x.payload.idx === chunkPayload.idx)) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          list.push({
            payload: chunkPayload,
            queueId,
            client: boundClient,
            connGen: boundClient.getConnectionGen(),
            startEpoch: sessionEpochRef.current,
            writeToken,
          });
          pendingSyncImgBytesRef.current += estBytes;
          pendingSyncImgChunksRef.current.set(key, list);
          return;
        }

        const startDelGen = convDeleteGenRef.current;
        const isOwnedAlive = () =>
          isSyncImageOwnerAlive(state) &&
          !wasConvDeletedSince(startDelGen, {
            contactId: state.contactId,
            senderFpr: state.peerFpr ?? "",
            groupId: state.groupId,
          });
        const retireDeletedSyncImage = async () => {
          zeroizeBytes(state.fileKey);
          if (incomingSyncImagesRef.current.get(key) === state) {
            incomingSyncImagesRef.current.delete(key);
          }
          await tauri.attachmentDelete(state.localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
          await tauri.fileTransferDelete(state.localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
        };

        if (!isOwnedAlive()) {
          await retireDeletedSyncImage();
          if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        if (
          chunkPayload.totalChunks !== state.meta.totalChunks ||
          chunkPayload.fileSha256 !== state.meta.sha256
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        let plain: Uint8Array;
        try {
          plain = decryptFileChunk({
            fileKey: state.fileKey,
            fileId: chunkPayload.fileId,
            idx: chunkPayload.idx,
            totalChunks: chunkPayload.totalChunks,
            fileSha256: chunkPayload.fileSha256,
            nonceB64: chunkPayload.nonceB64,
            ctB64: chunkPayload.ctB64,
          });
        } catch {
          // 密文损坏或认证标签不匹配：永久错误，安全 ACK 并丢弃
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        if (!isCurrent()) {
          plain.fill(0);
          return;
        }
        if (!isOwnedAlive()) {
          plain.fill(0);
          await retireDeletedSyncImage();
          if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        try {
          const encLocal = await pqSession.encryptLocalAttachmentChunkWithSession(
            null,
            state.localStorageId,
            chunkPayload.idx,
            plain,
            state.meta.totalChunks,
          );
          plain.fill(0);
          if (!isCurrent()) return;
          if (!isOwnedAlive()) {
            await retireDeletedSyncImage();
            if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          await tauri.attachmentPutChunk(
            state.localStorageId,
            chunkPayload.idx,
            bytesToBase64(encLocal),
            wsEpoch || undefined,
            writeToken ?? undefined,
          );
          if (!isCurrent()) return;
          if (!isOwnedAlive()) {
            await retireDeletedSyncImage();
            if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          state.receivedChunks.add(chunkPayload.idx);
          // P1-14: 分片写入后立即持久化最新 receivedChunks 进度，保证后续断连/重启无需重传已落盘分片
          await persistIncomingSyncImageState(state, {
            isCurrent: () => isCurrent() && isOwnedAlive(),
            wsEpoch,
            writeToken,
          });
          if (!isCurrent()) return;
          if (!isOwnedAlive()) {
            await retireDeletedSyncImage();
            if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          updateFileTransfer(state.localStorageId, {
            initial: {
              fileId: state.fileId,
              storageId: state.localStorageId,
              name: state.meta.name,
              mime: state.meta.mime,
              size: state.meta.size,
              direction: "out",
              completedChunks: state.receivedChunks.size,
              totalChunks: state.meta.totalChunks,
              stage: state.receivedChunks.size >= state.meta.totalChunks ? "verifying" : "transferring",
              status: "receiving",
              error: null,
            },
            completedChunks: state.receivedChunks.size,
            stage: state.receivedChunks.size >= state.meta.totalChunks ? "verifying" : "transferring",
            status: "receiving",
          });

          if (state.receivedChunks.size >= state.meta.totalChunks) {
            await tauri.attachmentAssemble(
              state.localStorageId,
              state.meta.totalChunks,
              wsEpoch || undefined,
              writeToken ?? undefined,
            );
            if (!isCurrent()) return;
            if (!isOwnedAlive()) {
              await retireDeletedSyncImage();
              if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }
            const ok = await verifyAssembledFileIntegrity(
              state.localStorageId,
              state.meta.size,
              state.meta.sha256,
              state.meta.totalChunks,
            );
            if (!isCurrent()) return;
            if (!isOwnedAlive()) {
              await retireDeletedSyncImage();
              if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }
            if (ok) {
              await tauri.attachmentMarkVerified(
                state.localStorageId,
                {
                  format: "pga2",
                  plainSize: state.meta.size,
                  sha256: state.meta.sha256,
                  totalChunks: state.meta.totalChunks,
                },
                wsEpoch || undefined,
                writeToken ?? undefined,
              );
              if (!isCurrent()) return;
              if (!isOwnedAlive()) {
                await retireDeletedSyncImage();
                if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
                return;
              }
              await tauri
                .fileTransferDelete(state.localStorageId, wsEpoch || undefined, writeToken ?? undefined)
                .catch(() => {});
              updateFileTransfer(state.localStorageId, {
                completedChunks: state.meta.totalChunks,
                stage: "ready",
                status: "ready",
                error: null,
              });
            } else {
              await tauri
                .attachmentDelete(state.localStorageId, wsEpoch || undefined, writeToken ?? undefined)
                .catch(() => {});
              await tauri
                .fileTransferDelete(state.localStorageId, wsEpoch || undefined, writeToken ?? undefined)
                .catch(() => {});
              updateFileTransfer(state.localStorageId, {
                stage: "error",
                status: "error",
                error: "同步图片校验失败",
              });
            }
            zeroizeBytes(state.fileKey);
            if (incomingSyncImagesRef.current.get(key) === state) {
              incomingSyncImagesRef.current.delete(key);
            }
          }
          if (typeof queueId === "number") boundClient.ack([queueId]);
        } catch {
          // 瞬时本地存储写入失败：不 ACK，保留服务端队列等待重连重试
          plain.fill(0);
        }
      };
      if (skipLock) return run();
      return withSyncImageLock(key, run);
    },
    [
      isSyncImageOwnerAlive,
      persistIncomingSyncImageState,
      restoreSyncImageCheckpoint,
      updateFileTransfer,
      verifyAssembledFileIntegrity,
      wasConvDeletedSince,
      withSyncImageLock,
    ],
  );

  const emitHistorySyncPayload = useCallback(
    async (
      targetDeviceId: string,
      sessionId: string,
      payload: HistorySyncPayload,
      binding?: {
        client: RelayClient;
        connGen: number;
        startEpoch: number;
        writeToken: number | null;
        /** P1-08: 数据帧必须传入单会话取消谓词，封装完成后发送前再次复核 */
        isStillValid?: () => boolean;
        /** P1-16: 需要等待中继 sync_ack 或精准 error 回包 */
        awaitRelayAck?: { role: "responder" | "requester"; timeoutMs?: number };
      },
    ): Promise<{ ok: boolean; error?: string; delivered?: number; queued?: number }> => {
      const client = binding?.client ?? relayClientRef.current;
      const startEpoch = binding?.startEpoch ?? sessionEpochRef.current;
      const writeToken = binding?.writeToken !== undefined ? binding.writeToken : activeWriteTokenRef.current;
      const startConnGen = binding?.connGen ?? client?.getConnectionGen() ?? -1;
      const curId = identityRef.current;
      const myDeviceId = deviceIdRef.current;
      const checkEnvAndRuntime = () =>
        !!client &&
        relayClientRef.current === client &&
        client.status === "online" &&
        client.getConnectionGen() === startConnGen &&
        relayDeviceSyncEnabledRef.current &&
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        (binding?.isStillValid ? binding.isStillValid() : true);
      if (
        !checkEnvAndRuntime() ||
        !curId ||
        !pqMetaRef.current ||
        !pqSession.isPqUnlocked() ||
        !myDeviceId ||
        !targetDeviceId ||
        targetDeviceId === myDeviceId
      ) {
        return { ok: false, error: "历史同步会话已中止或连接不可用" };
      }
      const myFpr = normalizeFpr(curId.fingerprint);
      if (!myFpr) return { ok: false, error: "身份未就绪" };
      try {
        const myBundle = myBundleRef.current ?? (await refreshMyBundle());
        if (!checkEnvAndRuntime()) {
          return { ok: false, error: "历史同步会话已中止或连接已变化" };
        }
        const msgId = randomMsgId();
        const roomId = historySyncRoomId(myFpr, sessionId, myDeviceId, targetDeviceId);
        const seal = await pqSession.sealV2WithActive(
          encodeHistorySyncPayload(payload),
          myFpr,
          [{ fpr: myFpr, bundle: myBundle }],
          {
            bundle: myBundle,
            ctx: { roomId, msgId, recipients: [myFpr] },
            padBucket: settingsRef.current.padSealedMessages !== false,
          },
        );
        // P1-08: 封装完成后发送前再次核对单会话取消信号，杜绝取消后仍发送在途 batch
        if (!checkEnvAndRuntime()) {
          return { ok: false, error: "历史同步已在封装期间取消" };
        }
        // P1-01: 使用传输感知分块器并严格满足默认 Rust 中继 8192 B / 128 块上限
        const blocks = splitMessageForNetwork(sealToBytes(seal), DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId,
        }).map((b) => b.text);

        if (binding?.awaitRelayAck) {
          const timeoutMs = binding.awaitRelayAck.timeoutMs ?? HISTORY_RELAY_ACK_TIMEOUT_MS;
          const ackPromise = new Promise<{ delivered: number; queued: number }>((resolve, reject) => {
            const timer = setTimeout(() => {
              pendingHistorySyncSendsRef.current.delete(msgId);
              reject(new Error("等待中继接收历史同步帧超时"));
            }, timeoutMs);
            pendingHistorySyncSendsRef.current.set(msgId, {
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
            const pending = pendingHistorySyncSendsRef.current.get(msgId);
            if (pending) {
              clearTimeout(pending.timer);
              pendingHistorySyncSendsRef.current.delete(msgId);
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
    },
    [refreshMyBundle],
  );

  const buildHistorySnapshot = useCallback(
    async (
      sessionId: string,
      requesterDeviceId: string,
      myDeviceId: string,
      isCurrent: () => boolean,
    ): Promise<{
      batches: HistoryBatchPayload[];
      totalContacts: number;
      totalGroups: number;
      totalMessages: number;
      omittedContacts: number;
      omittedGroups: number;
      omittedMessages: number;
      truncatedByBatchCap: boolean;
    } | null> => {
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      if (!myFpr) return null;
      const hexFprRe = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
      // R5-P1-01: 捕获与数据库行严格一致的点时间 (allContacts, clockSnapshot) 对，
      // 乐观重试避免在慢/挂起 contactsList 上持锁死锁，且绝不用后续变化后的实时时钟污染旧联系人行
      let allContacts: Contact[] = [];
      let clockSnapshot = new Map<string, ContactSyncClockEntry>();
      let capturedConsistent = false;
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const vBefore = contactClockVersionRef.current;
        const candidateContacts = await tauri.contactsList();
        if (!isCurrent()) return null;
        const ok = await withContactClockWriteLock(async () => {
          if (!isCurrent()) return false;
          if (contactClockVersionRef.current !== vBefore) return false;
          const snap = new Map<string, ContactSyncClockEntry>();
          for (const [k, v] of contactSyncClockRef.current.entries()) {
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
        await withContactClockWriteLock(async () => {
          if (!isCurrent()) return;
          allContacts = await tauri.contactsList();
          if (!isCurrent()) return;
          const snap = new Map<string, ContactSyncClockEntry>();
          for (const [k, v] of contactSyncClockRef.current.entries()) {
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
        if (!hexFprRe.test(fpr) || !c.publicKey?.trim()) continue;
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
          createdAt: c.createdAt > 0 ? c.createdAt : Date.now(),
          ...(revTs !== undefined ? { updatedAt: revTs } : {}),
        });
      }

      // P1-02: 严格排除当前或历史上绑定过 pigeon-room 端点的群组（含已移除端点后保留的历史），绝不混入独立房间历史
      const allGroups = await tauri.groupsList();
      if (!isCurrent()) return null;
      const snapshotGroups: HistorySyncGroup[] = [];
      const exportGroups = allGroups.filter((g) => !isHistoricallyRoomBoundGroupId(g.id));
      for (const g of exportGroups) {
        const creator = normalizeFpr(g.creator);
        const members = Array.from(
          new Set(g.members.map((m) => normalizeFpr(m)).filter((m) => hexFprRe.test(m))),
        );
        if (!hexFprRe.test(creator) || members.length === 0) continue;
        snapshotGroups.push({
          id: g.id.toLowerCase(),
          name: g.name,
          creator,
          members,
          createdAt: g.createdAt > 0 ? g.createdAt : Date.now(),
        });
      }

      const snapshotMessages: HistorySyncMessage[] = [];
      for (const c of exportContacts) {
        const peerFpr = normalizeFpr(c.fingerprint);
        if (!hexFprRe.test(peerFpr)) continue;
        const dmRoomBound = isHistoricallyRoomBoundDmFpr(peerFpr);
        const rows = await tauri.messagesList(c.id);
        if (!isCurrent()) return null;
        const decRows = await decryptMessageRows(rows);
        if (!isCurrent()) return null;
        for (const m of decRows) {
          if (!m.msgId || !m.msgId.trim() || isLocalEncryptedString(m.body)) continue;
          // P1-02: 绝不导出独立房间消息；对于当前或历史上绑定过独立房间私聊的联系人，保守排除来源不明的旧版未标记消息
          if (m.channel === "room") continue;
          if (dmRoomBound && m.channel !== "relay") continue;
          const senderFpr = normalizeFpr(m.senderFpr || (m.direction === "out" ? myFpr : peerFpr));
          if (!hexFprRe.test(senderFpr)) continue;
          snapshotMessages.push({
            targetType: "dm",
            peerFpr,
            direction: m.direction,
            msgId: m.msgId,
            body: stripAttachmentForHistory(m.body),
            signatureOk: Boolean(m.signatureOk),
            status: m.status,
            senderFpr,
            createdAt: m.createdAt > 0 ? m.createdAt : Date.now(),
            ...(m.channel ? { channel: m.channel } : {}),
          });
        }
      }
      for (const g of exportGroups) {
        const gid = g.id.toLowerCase();
        const rows = await tauri.messagesListByGroup(g.id);
        if (!isCurrent()) return null;
        const decRows = await decryptMessageRows(rows);
        if (!isCurrent()) return null;
        for (const m of decRows) {
          if (!m.msgId || !m.msgId.trim() || isLocalEncryptedString(m.body)) continue;
          if (m.channel === "room") continue;
          const senderFpr = normalizeFpr(m.senderFpr || (m.direction === "out" ? myFpr : ""));
          if (!hexFprRe.test(senderFpr)) continue;
          snapshotMessages.push({
            targetType: "group",
            groupId: gid,
            direction: m.direction,
            msgId: m.msgId,
            body: stripAttachmentForHistory(m.body),
            signatureOk: Boolean(m.signatureOk),
            status: m.status,
            senderFpr,
            createdAt: m.createdAt > 0 ? m.createdAt : Date.now(),
            ...(m.channel ? { channel: m.channel } : {}),
          });
        }
      }

      return packHistoryBatches(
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
    },
    [decryptMessageRows, isHistoricallyRoomBoundDmFpr, isHistoricallyRoomBoundGroupId, withContactClockWriteLock],
  );

  const handleHistorySyncPayload = useCallback(
    async (
      hp: HistorySyncPayload,
      fromDeviceId: string,
      queueId: number | undefined,
      ctx: {
        boundClient: RelayClient;
        startConnGen: number;
        startEpoch: number;
        writeToken: number | null;
        isCurrent: () => boolean;
      },
    ) => {
      const { boundClient, startConnGen, startEpoch, writeToken, isCurrent } = ctx;
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      const myDeviceId = deviceIdRef.current;
      const wsEpoch = workspaceEpochRef.current;
      if (!myFpr || !myDeviceId || !isCurrent()) return;
      const sendBinding = { client: boundClient, connGen: startConnGen, startEpoch, writeToken };
      const hasExactBatchIndexSet = (received: Set<number>, total: number): boolean => {
        if (total < 0 || received.size !== total) return false;
        for (let idx = 0; idx < total; idx += 1) {
          if (!received.has(idx)) return false;
        }
        return true;
      };
      const armReceiveIdleTimer = (rt: NonNullable<typeof outgoingHistoryRuntimeRef.current>) => {
        if (rt.expiryTimer) {
          clearTimeout(rt.expiryTimer);
          rt.expiryTimer = null;
        }
        rt.expiryTimer = setTimeout(() => {
          if (outgoingHistoryRuntimeRef.current !== rt || rt.cancelled || rt.phase !== "receiving") return;
          rt.cancelled = true;
          rt.expiryTimer = null;
          clearPendingHistorySyncSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_timeout");
          outgoingHistoryRuntimeRef.current = null;
          setOutgoingHistorySync((prev) =>
            prev && prev.sessionId === rt.sessionId
              ? { ...prev, phase: "error", error: "等待对方设备下一批数据超时，请重试" }
              : prev,
          );
        }, HISTORY_RECEIVE_IDLE_TIMEOUT_MS);
      };

      if (hp.kind === "pigeon-history-done-ack") {
        // P1-16: 严格校验会话、请求设备、连接代次与 totalBatches；支持 done-ack 早于中继 sync_ack 到达，仅当双方均确认后推进至 receiver_confirmed
        const pendingDone = awaitingDoneAckResponderRef.current;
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
            setIncomingHistorySync((prev) =>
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
          void emitHistorySyncPayload(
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
        if (incomingHistoryRuntimeRef.current) {
          if (
            incomingHistoryRuntimeRef.current.sessionId === hp.sessionId &&
            incomingHistoryRuntimeRef.current.requesterDeviceId === fromDeviceId
          ) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          void emitHistorySyncPayload(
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
        const placeholderRt = {
          sessionId: hp.sessionId,
          requesterDeviceId: fromDeviceId,
          requesterName: hp.requesterName,
          pairCode,
          expiresAt: hp.expiresAt,
          phase: "awaiting_approval" as const,
          batches: [] as HistoryBatchPayload[],
          totalContacts: 0,
          totalGroups: 0,
          totalMessages: 0,
          omittedContacts: 0,
          omittedGroups: 0,
          omittedMessages: 0,
          truncatedByBatchCap: false,
          sentBatches: 0,
          expiryTimer: null as ReturnType<typeof setTimeout> | null,
          ackWaiters: new Map<
            number,
            { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }
          >(),
          cancelled: false,
          client: boundClient,
          connGen: startConnGen,
          startEpoch,
          writeToken,
        };
        const remainMs = Math.max(0, hp.expiresAt - Date.now());
        placeholderRt.expiryTimer = setTimeout(() => {
          if (incomingHistoryRuntimeRef.current !== placeholderRt || placeholderRt.phase !== "awaiting_approval") return;
          placeholderRt.cancelled = true;
          placeholderRt.expiryTimer = null;
          incomingHistoryRuntimeRef.current = null;
          setIncomingHistorySync((prev) =>
            prev && prev.sessionId === placeholderRt.sessionId
              ? { ...prev, phase: "error", error: "同步请求已过期" }
              : prev,
          );
          void emitHistorySyncPayload(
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
        incomingHistoryRuntimeRef.current = placeholderRt;

        let snap: Awaited<ReturnType<typeof buildHistorySnapshot>> = null;
        let snapError = false;
        try {
          snap = await buildHistorySnapshot(hp.sessionId, fromDeviceId, myDeviceId, () => {
            return isCurrent() && incomingHistoryRuntimeRef.current === placeholderRt && !placeholderRt.cancelled;
          });
        } catch {
          snapError = true;
        }
        if (!isCurrent() || incomingHistoryRuntimeRef.current !== placeholderRt || placeholderRt.cancelled) {
          if (placeholderRt.expiryTimer) {
            clearTimeout(placeholderRt.expiryTimer);
            placeholderRt.expiryTimer = null;
          }
          if (incomingHistoryRuntimeRef.current === placeholderRt) {
            incomingHistoryRuntimeRef.current = null;
          }
          return;
        }
        if (snapError || !snap) {
          placeholderRt.cancelled = true;
          if (placeholderRt.expiryTimer) {
            clearTimeout(placeholderRt.expiryTimer);
            placeholderRt.expiryTimer = null;
          }
          incomingHistoryRuntimeRef.current = null;
          void emitHistorySyncPayload(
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

        setIncomingHistorySync({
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
        const rt = outgoingHistoryRuntimeRef.current;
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
        setOutgoingHistorySync((prev) =>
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
        const rt = outgoingHistoryRuntimeRef.current;
        if (!rt || rt.sessionId !== hp.sessionId || rt.targetDeviceId !== fromDeviceId) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        rt.cancelled = true;
        if (rt.expiryTimer) {
          clearTimeout(rt.expiryTimer);
          rt.expiryTimer = null;
        }
        clearPendingHistorySyncSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_rejected");
        outgoingHistoryRuntimeRef.current = null;
        const msgMap: Record<HistoryRejectReason, string> = {
          denied: "对方设备已拒绝历史同步请求",
          busy: "对方设备正在处理另一项历史同步请求",
          expired: "历史同步请求已过期",
          cancelled: "对方设备已取消历史同步",
          error: hp.message || "对方设备无法完成历史同步",
        };
        setOutgoingHistorySync((prev) =>
          prev && prev.sessionId === rt.sessionId
            ? { ...prev, phase: "rejected", error: msgMap[hp.reason] || hp.message || "同步请求未获通过" }
            : prev,
        );
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      if (hp.kind === "pigeon-history-cancel") {
        const inc = incomingHistoryRuntimeRef.current;
        if (inc && inc.sessionId === hp.sessionId && inc.requesterDeviceId === fromDeviceId) {
          inc.cancelled = true;
          if (inc.expiryTimer) {
            clearTimeout(inc.expiryTimer);
            inc.expiryTimer = null;
          }
          clearPendingHistorySyncSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_cancelled");
          for (const w of inc.ackWaiters.values()) {
            clearTimeout(w.timer);
            w.reject(new Error("history_sync_cancelled"));
          }
          inc.ackWaiters.clear();
          incomingHistoryRuntimeRef.current = null;
          setIncomingHistorySync((prev) =>
            prev && prev.sessionId === inc.sessionId
              ? { ...prev, phase: "cancelled", error: hp.reason || "对方设备已取消同步" }
              : prev,
          );
        }
        const out = outgoingHistoryRuntimeRef.current;
        if (out && out.sessionId === hp.sessionId && out.targetDeviceId === fromDeviceId) {
          out.cancelled = true;
          if (out.expiryTimer) {
            clearTimeout(out.expiryTimer);
            out.expiryTimer = null;
          }
          clearPendingHistorySyncSends({ sessionId: out.sessionId, role: "requester" }, "history_sync_cancelled");
          outgoingHistoryRuntimeRef.current = null;
          setOutgoingHistorySync((prev) =>
            prev && prev.sessionId === out.sessionId
              ? { ...prev, phase: "cancelled", error: hp.reason || "对方设备已取消同步" }
              : prev,
          );
        }
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      if (hp.kind === "pigeon-history-batch-ack") {
        const inc = incomingHistoryRuntimeRef.current;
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
        const rt = outgoingHistoryRuntimeRef.current;
        if (
          !rt ||
          rt.sessionId !== hp.sessionId ||
          rt.targetDeviceId !== fromDeviceId ||
          (rt.phase !== "receiving" && rt.phase !== "awaiting_approval")
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        const isRtCurrent = () =>
          isCurrent() && outgoingHistoryRuntimeRef.current === rt && !rt.cancelled;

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
              await emitHistorySyncPayload(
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
            let addedGroups = 0;
            let addedMessages = 0;
            let skippedMessages = 0;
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
                    continue;
                  }
                } else {
                  const info = await pgp.inspectPublicKey(insp.pgpArmor).catch(() => null);
                  if (!isRtCurrent()) return;
                  if (!info || normalizeFpr(info.fingerprint) !== c.fingerprint) {
                    skippedContacts += 1;
                    continue;
                  }
                }

                await withContactFprLock(c.fingerprint, async () => {
                  if (!isRtCurrent()) return;
                  let contactOutcome: {
                    kind: "added" | "updated" | "skipped";
                    contact?: Contact;
                    keyUpgraded?: boolean;
                  } = { kind: "skipped" };

                  // P1-06: 与本机操作/实时镜像保持同一锁序（指纹锁 -> 时钟锁），尊重删除墓碑与较新核验决策，单事务原子提交联系人+时钟
                  await withContactClockWriteLock(async () => {
                    if (!isRtCurrent()) return;
                    const freshContacts = await tauri.contactsList();
                    if (!isRtCurrent()) return;
                    const existing = freshContacts.find((x) => normalizeFpr(x.fingerprint) === c.fingerprint);
                    const clockRec = contactSyncClockRef.current.get(c.fingerprint);
                    const localRev = clockRec ? Math.max(clockRec.lastUpdatedAt, clockRec.deletedAt ?? 0) : 0;

                    if (!existing) {
                      // P1-06: 尊重本地删除墓碑——缺少可比较修订时间或修订不晚于 deletedAt 的历史记录绝不复活已删联系人
                      if (clockRec?.deletedAt && (c.updatedAt === undefined || c.updatedAt <= clockRec.deletedAt)) {
                        contactOutcome = { kind: "skipped" };
                        return;
                      }
                      // 绝不以 createdAt 冒充编辑修订时间：有显式 updatedAt 时取 max(localRev, updatedAt)，旧版缺失时保留 localRev（新联系人记 0）
                      const nextClockTs = c.updatedAt !== undefined ? Math.max(localRev, c.updatedAt) : localRev;
                      const candidateClock = new Map(contactSyncClockRef.current);
                      candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                      const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                        startEpoch,
                        wsEpoch,
                        writeToken,
                      });
                      if (!isRtCurrent()) return;
                      const created = await tauri.contactAdd(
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
                      setContactSyncClockMap(candidateClock);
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
                      contactOutcome = { kind: "skipped" };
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
                      const candidateClock = new Map(contactSyncClockRef.current);
                      candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                      const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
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
                      const saved = await tauri.contactUpdate(
                        updated,
                        wsEpoch || undefined,
                        writeToken ?? undefined,
                        clockEntry,
                      );
                      if (!isRtCurrent()) return;
                      setContactSyncClockMap(candidateClock);
                      contactOutcome = { kind: "updated", contact: saved, keyUpgraded };
                    } else if (historyIsStrictlyNewer && nextClockTs > localRev) {
                      const candidateClock = new Map(contactSyncClockRef.current);
                      candidateClock.set(c.fingerprint, { lastUpdatedAt: nextClockTs });
                      const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                        startEpoch,
                        wsEpoch,
                        writeToken,
                      });
                      if (!isRtCurrent()) return;
                      await tauri.settingsSet(
                        clockEntry.key,
                        clockEntry.value,
                        wsEpoch || undefined,
                        writeToken ?? undefined,
                      );
                      if (!isRtCurrent()) return;
                      setContactSyncClockMap(candidateClock);
                      contactOutcome = { kind: "skipped" };
                    } else {
                      contactOutcome = { kind: "skipped" };
                    }
                  });

                  if (!isRtCurrent()) return;
                  if (contactOutcome.kind === "added" && contactOutcome.contact) {
                    const created = contactOutcome.contact;
                    if (!contactsRef.current.some((x) => x.id === created.id)) {
                      contactsRef.current = [...contactsRef.current, created];
                      setContacts(contactsRef.current);
                      addedContacts += 1;
                    } else {
                      skippedContacts += 1;
                    }
                    setMessages((m) => ({ ...m, [String(created.id)]: m[String(created.id)] ?? [] }));
                    touchedContactFprs.add(c.fingerprint);
                  } else if (contactOutcome.kind === "updated" && contactOutcome.contact) {
                    const saved = contactOutcome.contact;
                    contactsRef.current = contactsRef.current.map((x) => (x.id === saved.id ? saved : x));
                    setContacts(contactsRef.current);
                    addedContacts += 1;
                    if (contactOutcome.keyUpgraded) touchedContactFprs.add(c.fingerprint);
                  } else {
                    skippedContacts += 1;
                  }
                });
              }

              // 2. P1-02 & P1-03: 合并私人中继群组（排除 pigeon-room 群；绝不将历史成员并入已有实时群成员；
              //    历史新建群将 membershipUnverified=true 与群记录同事务原子写入 DB，待实时 group_state 到达前禁止群发）
              for (const g of hp.groups ?? []) {
                if (!isRtCurrent()) return;
                if (isHistoricallyRoomBoundGroupId(g.id)) continue;
                const existing = groupsRef.current.find((x) => x.id.toLowerCase() === g.id.toLowerCase());
                if (!existing) {
                  const created = await tauri.groupUpsert(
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
                  if (!groupsRef.current.some((x) => x.id.toLowerCase() === created.id.toLowerCase())) {
                    groupsRef.current = [...groupsRef.current, created];
                    setGroups(groupsRef.current);
                    syncUnverifiedGroupIdsFromGroups(groupsRef.current);
                  }
                  setMessages((m) => ({ ...m, [created.id]: m[created.id] ?? [] }));
                  addedGroups += 1;
                }
                // P1-03: 已有群组保持当前权威 members 不变，严禁将历史快照里的已退群成员并回！
              }

              // 3. P1-02 & P1-10: 排除独立房间消息，使用持久化层原子去重 messageAddIfAbsent 合并消息
              const importedByWmConvKey = new Map<string, Message[]>();
              for (const m of hp.messages ?? []) {
                if (!isRtCurrent()) return;
                if (m.channel === "room") {
                  skippedMessages += 1;
                  continue;
                }
                let targetContactId: number | null = null;
                let targetGroupId: string | null = null;
                let msgKey = "";
                let convKey = "";
                if (m.targetType === "dm" && m.peerFpr) {
                  // P1-02: 若接收端已将此联系人绑定独立房间私聊，则保守拒绝非显式 relay 渠道的模糊历史消息
                  if (isHistoricallyRoomBoundDmFpr(m.peerFpr) && m.channel !== "relay") {
                    skippedMessages += 1;
                    continue;
                  }
                  const peer = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === m.peerFpr);
                  if (!peer) {
                    skippedMessages += 1;
                    continue;
                  }
                  targetContactId = peer.id;
                  msgKey = String(peer.id);
                  convKey = `c:${peer.id}`;
                } else if (m.targetType === "group" && m.groupId) {
                  if (isHistoricallyRoomBoundGroupId(m.groupId)) {
                    skippedMessages += 1;
                    continue;
                  }
                  const grp = groupsRef.current.find((g) => g.id.toLowerCase() === m.groupId!.toLowerCase());
                  if (!grp) {
                    skippedMessages += 1;
                    continue;
                  }
                  targetGroupId = grp.id;
                  msgKey = grp.id;
                  convKey = `g:${grp.id}`;
                } else {
                  skippedMessages += 1;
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
                    storageId: localStorageId,
                    syncedFromOtherDevice: true,
                  });
                }

                const encBody = await encryptMessageBody(plainBody);
                if (!isRtCurrent()) return;
                const insertRes = await tauri.messageAddIfAbsent(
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
                  historySyncedMsgIdsRef.current.add(insertedMsg.id);
                  const wmConvKey = targetGroupId ? `group:${targetGroupId}` : targetContactId !== null ? `chat:${targetContactId}` : null;
                  if (wmConvKey) {
                    const bucket = importedByWmConvKey.get(wmConvKey) ?? [];
                    bucket.push(insertedMsg);
                    importedByWmConvKey.set(wmConvKey, bucket);
                  }
                  insertMessageSorted(msgKey, insertedMsg);
                  addedMessages += 1;
                } else {
                  skippedMessages += 1;
                }
              }

              // P2-03: 同步导入的历史批次单调推进基线已读水位（不倒退更高水位、不清除既有回填未读、不误吞更新的实时/排队未读）
              if (importedByWmConvKey.size > 0 && isRtCurrent()) {
                let wmChanged = false;
                const nextWmMap: ReadWatermarkMap = { ...readWatermarksRef.current };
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
                  readWatermarksRef.current = nextWmMap;
                  setReadWatermarks(nextWmMap);
                  persistReadWatermarksNow({ startEpoch, wsEpoch, writeToken });
                }
              }
            } catch (err) {
              // 落库失败绝不发送 batch-ack 或 ACK queueId，以免中继提前删除未落盘批次
              if (!isRtCurrent()) return;
              rt.cancelled = true;
              if (rt.expiryTimer) {
                clearTimeout(rt.expiryTimer);
                rt.expiryTimer = null;
              }
              clearPendingHistorySyncSends({ sessionId: rt.sessionId, role: "requester" }, "history_batch_write_failed");
              outgoingHistoryRuntimeRef.current = null;
              const errMsg = err instanceof Error ? err.message : "写入历史记录失败";
              setOutgoingHistorySync((prev) =>
                prev && prev.sessionId === rt.sessionId
                  ? { ...prev, phase: "error", error: `导入第 ${hp.batchIdx + 1} 批失败：${errMsg}` }
                  : prev,
              );
              return;
            }

            if (!isRtCurrent()) return;
            // P2-04: 历史导入新增或升级联系人后，立即唤醒暂存的待补钥中继/同步入站消息（绝不赋予历史群成员权威）
            for (const fpr of touchedContactFprs) {
              drainPendingRelayMessages({ senderFpr: fpr });
              drainPendingSyncMessages({ peerFpr: fpr });
            }

            rt.receivedBatchIdxs.add(hp.batchIdx);
            rt.importedContacts += addedContacts;
            rt.skippedContacts += skippedContacts;
            rt.importedGroups += addedGroups;
            rt.importedMessages += addedMessages;
            rt.skippedMessages += skippedMessages;

            const isComplete =
              rt.donePayload !== null &&
              rt.totalBatches !== null &&
              rt.donePayload.totalBatches === rt.totalBatches &&
              hasExactBatchIndexSet(rt.receivedBatchIdxs, rt.totalBatches);
            const expectedTotal = rt.totalBatches ?? hp.totalBatches;
            if (isComplete) {
              if (rt.expiryTimer) {
                clearTimeout(rt.expiryTimer);
                rt.expiryTimer = null;
              }
              outgoingHistoryRuntimeRef.current = null;
            } else {
              armReceiveIdleTimer(rt);
            }
            setOutgoingHistorySync((prev) =>
              prev && prev.sessionId === rt.sessionId
                ? {
                    ...prev,
                    phase: isComplete ? "done" : "receiving",
                    receivedBatches: rt.receivedBatchIdxs.size,
                    totalBatches: expectedTotal,
                    importedContacts: rt.importedContacts,
                    skippedContacts: rt.skippedContacts,
                    importedGroups: rt.importedGroups,
                    importedMessages: rt.importedMessages,
                    skippedMessages: rt.skippedMessages,
                    error: null,
                  }
                : prev,
            );

            await emitHistorySyncPayload(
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
              await emitHistorySyncPayload(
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
        const rt = outgoingHistoryRuntimeRef.current;
        if (!rt || rt.sessionId !== hp.sessionId || rt.targetDeviceId !== fromDeviceId) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        const isRtCurrent = () =>
          isCurrent() && outgoingHistoryRuntimeRef.current === rt && !rt.cancelled;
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
              if (rt.expiryTimer) {
                clearTimeout(rt.expiryTimer);
                rt.expiryTimer = null;
              }
              outgoingHistoryRuntimeRef.current = null;
            }
            setOutgoingHistorySync((prev) =>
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
                    importedGroups: rt.importedGroups,
                    importedMessages: rt.importedMessages,
                    skippedMessages: rt.skippedMessages,
                    error: null,
                  }
                : prev,
            );
            if (isComplete) {
              await emitHistorySyncPayload(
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
        return;
      }
    },
    [
      buildEncryptedContactClockEntry,
      buildHistorySnapshot,
      clearAwaitingDoneAckResponder,
      clearPendingHistorySyncSends,
      drainPendingRelayMessages,
      drainPendingSyncMessages,
      emitHistorySyncPayload,
      encryptMessageBody,
      insertMessageSorted,
      isHistoricallyRoomBoundDmFpr,
      isHistoricallyRoomBoundGroupId,
      persistReadWatermarksNow,
      syncUnverifiedGroupIdsFromGroups,
      withContactClockWriteLock,
      withContactFprLock,
    ],
  );


  const handleSelfSyncMessage = useCallback(
    async (
      fromDeviceId: string,
      outerMsgId: string,
      blocks: string[],
      queueId?: number,
      binding?: {
        client?: RelayClient | null;
        connGen?: number;
        startEpoch?: number;
        writeToken?: number | null;
        attempt?: number;
      },
    ) => {
      const startEpoch = binding?.startEpoch ?? sessionEpochRef.current;
      const writeToken = binding?.writeToken !== undefined ? binding.writeToken : activeWriteTokenRef.current;
      const boundClient = binding?.client ?? relayClientRef.current;
      const startConnGen = binding?.connGen ?? boundClient?.getConnectionGen() ?? -1;
      const attempt = binding?.attempt ?? 0;
      const wsEpoch = workspaceEpochRef.current;
      const isCurrent = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === writeToken &&
        unlockedRef.current &&
        isLocalCryptoReady() &&
        !!boundClient &&
        relayClientRef.current === boundClient &&
        boundClient.getConnectionGen() === startConnGen;
      if (!isCurrent() || !boundClient) return;

      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      const myDeviceId = deviceIdRef.current;
      if (!myFpr) return;

      // 忽略本设备自己的回显
      if (fromDeviceId && myDeviceId && fromDeviceId === myDeviceId) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      const { blocks: parsedBlocks } = parseBlocks(blocks.join("\n\n"));
      const matchingBlocks = parsedBlocks.filter((b) => b.ok && b.msgId === outerMsgId);
      const asm = matchingBlocks.length > 0 ? assemble(matchingBlocks) : { complete: false, binary: null };
      if (!asm.complete || !asm.binary || !isSealV2(asm.binary)) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      let payload: SyncPayload | null = null;
      let historyPayload: HistorySyncPayload | null = null;
      try {
        const seal = parseSeal(asm.binary);
        if (normalizeFpr(seal.from) !== myFpr) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        const myBundle = myBundleRef.current ?? (await refreshMyBundle());
        if (!isCurrent()) return;
        const opened = await pqSession.openSealV2WithActive(
          seal,
          myFpr,
          { edPk: myBundle.edPk, mldsaPk: myBundle.mldsaPk },
          {
            expectedFrom: myFpr,
            expectedMsgId: outerMsgId,
            requireRecipients: true,
          },
        );
        if (!isCurrent()) return;
        const roomId = opened.ctx?.roomId;
        if (
          !opened.sigOk ||
          !opened.contextOk ||
          typeof roomId !== "string" ||
          opened.ctx?.msgId !== outerMsgId
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        if (roomId === selfSyncRoomId(myFpr)) {
          payload = parseSyncPayload(opened.text);
        } else if (roomId.startsWith(HISTORY_SYNC_ROOM_PREFIX)) {
          const parsedHistory = parseHistorySyncPayload(opened.text);
          if (
            !parsedHistory ||
            !fromDeviceId ||
            !myDeviceId ||
            fromDeviceId === myDeviceId ||
            parsedHistory.fromDeviceId !== fromDeviceId ||
            parsedHistory.toDeviceId !== myDeviceId ||
            roomId !== historySyncRoomId(myFpr, parsedHistory.sessionId, fromDeviceId, myDeviceId)
          ) {
            if (typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }
          historyPayload = parsedHistory;
        } else {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
      } catch {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      if (historyPayload) {
        await handleHistorySyncPayload(historyPayload, fromDeviceId, queueId, {
          boundClient,
          startConnGen,
          startEpoch,
          writeToken,
          isCurrent,
        });
        return;
      }

      if (!payload || (fromDeviceId && payload.originDeviceId !== fromDeviceId) || (myDeviceId && payload.originDeviceId === myDeviceId)) {
        if (typeof queueId === "number") boundClient.ack([queueId]);
        return;
      }

      const bufferSync = (filter: { peerFpr?: string; groupId?: string }) => {
        if (!isCurrent() || attempt >= MAX_PENDING_RELAY_REPLAY_ATTEMPTS) return;
        const dup = pendingSyncMessagesRef.current.find((x) =>
          queueId !== undefined
            ? x.client === boundClient && x.connGen === startConnGen && x.queueId === queueId
            : x.client === boundClient && x.connGen === startConnGen && x.outerMsgId === outerMsgId,
        );
        if (!dup && pendingSyncMessagesRef.current.length < MAX_PENDING_RELAY_MESSAGES) {
          pendingSyncMessagesRef.current.push({
            fromDeviceId,
            outerMsgId,
            blocks,
            queueId,
            client: boundClient,
            connGen: startConnGen,
            startEpoch,
            writeToken,
            peerFpr: filter.peerFpr,
            groupId: filter.groupId,
            attempts: attempt,
          });
        }
        if (filter.peerFpr) {
          requestRelayKeyLookupOnce(boundClient, startConnGen, filter.peerFpr);
        }
      };

      if (payload.kind === "pigeon-sync-out-msg") {
        let targetContactId: number | null = null;
        let targetGroupId: string | null = null;
        let msgKey = "";
        if (payload.targetType === "dm" && payload.peerFpr) {
          const peerContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === payload.peerFpr);
          if (!peerContact) {
            bufferSync({ peerFpr: payload.peerFpr });
            return;
          }
          targetContactId = peerContact.id;
          msgKey = String(peerContact.id);
        } else if (payload.targetType === "group" && payload.groupId) {
          const grp = groupsRef.current.find((g) => g.id === payload.groupId);
          if (!grp) {
            bufferSync({ groupId: payload.groupId });
            return;
          }
          targetGroupId = grp.id;
          msgKey = grp.id;
        } else {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        try {
          const encBody = await encryptMessageBody(payload.text);
          if (!isCurrent()) return;
          const insertRes = await tauri.messageAddIfAbsent(
            {
              contactId: targetContactId,
              groupId: targetGroupId,
              direction: "out",
              body: encBody,
              msgId: payload.msgId,
              blocks: [],
              signatureOk: true,
              status: payload.status,
              senderFpr: myFpr,
              channel: "relay",
              createdAt: payload.createdAt,
            },
            wsEpoch || undefined,
            writeToken ?? undefined,
          );
          if (!isCurrent()) return;
          if (insertRes.inserted) {
            insertMessageSorted(msgKey, { ...insertRes.message, body: payload.text });
          }
          if (typeof queueId === "number") boundClient.ack([queueId]);
        } catch {
          // 落盘失败时不 ACK，等待下次重连重放
        }
        return;
      }

      if (payload.kind === "pigeon-sync-contact") {
        if (payload.fingerprint === myFpr) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        const contactPayload = payload;
        try {
          // P1-06 & P1-07 & P1-09: 首 await 前同步获取按指纹互斥锁，并强制单调事件时钟 + 删除墓碑 + 整体拒绝降级
          await withContactFprLock(contactPayload.fingerprint, async () => {
            if (!isCurrent()) return;
            const clock = contactSyncClockRef.current.get(contactPayload.fingerprint);
            const latestClockTs = clock ? Math.max(clock.lastUpdatedAt, clock.deletedAt ?? 0) : 0;
            if (contactPayload.updatedAt <= latestClockTs) {
              // R3-P2-01: 若重放的删除事件与已记墓碑同时间，仍检查是否存在未落盘同步图片检查点并补齐取消后再 ACK
              if (contactPayload.action === "delete" && clock?.deletedAt === contactPayload.updatedAt) {
                const lingeringKeys = await collectSyncImageTombstoneKeys([], {
                  contactFpr: contactPayload.fingerprint,
                });
                if (!isCurrent()) return;
                const unpersisted = [...lingeringKeys].filter((k) => !persistedSyncImgTombstonesRef.current.has(k));
                if (unpersisted.length > 0) {
                  await persistSyncImgTombstones(unpersisted, { startEpoch, wsEpoch, writeToken });
                  if (!isCurrent()) return;
                  await cleanupAttachmentsFromMessages([], {
                    contactFpr: contactPayload.fingerprint,
                    skipTombstonePersist: true,
                  }).catch(() => {});
                }
              }
              if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }

            if (contactPayload.action === "delete") {
              const freshList = await tauri.contactsList();
              if (!isCurrent()) return;
              const existing = freshList.find((c) => normalizeFpr(c.fingerprint) === contactPayload.fingerprint);
              if (existing) {
                // 快速预检内存中已知消息，减少不必要事务加密开销；真正权威判断在单事务 contactDeleteGuarded 内完成
                let latestMemTs = 0;
                for (const m of messagesRef.current[String(existing.id)] ?? []) {
                  if (m.createdAt > latestMemTs) latestMemTs = m.createdAt;
                }
                if (latestMemTs > 0 && contactPayload.updatedAt <= latestMemTs) {
                  if (typeof queueId === "number") boundClient.ack([queueId]);
                  return;
                }
                let snapMsgs = [...(messagesRef.current[String(existing.id)] ?? [])];
                let collectedAnySyncImgKeys = false;
                let shouldAck = false;
                let deletedCommitted = false;
                // P1-06 & R3-P2-01 & R5-P2-01: 先加密时钟，再以 syncImgManifestSeqRef 协同收集最新同步图片墓碑并在墓碑锁内单事务原子提交；
                // 任一环节（含 fileTransferList 读取或原子提交）失败均整体回滚且绝不删除检查点或提前 ACK！
                await withContactClockWriteLock(async () => {
                  if (!isCurrent()) return;
                  const curClock = contactSyncClockRef.current.get(contactPayload.fingerprint);
                  const curTs = curClock ? Math.max(curClock.lastUpdatedAt, curClock.deletedAt ?? 0) : 0;
                  if (contactPayload.updatedAt <= curTs) {
                    shouldAck = true;
                    return;
                  }
                  const candidateClock = new Map(contactSyncClockRef.current);
                  candidateClock.set(contactPayload.fingerprint, {
                    lastUpdatedAt: contactPayload.updatedAt,
                    deletedAt: contactPayload.updatedAt,
                  });
                  const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                    startEpoch,
                    wsEpoch,
                    writeToken,
                  });
                  if (!isCurrent()) return;

                  let done = false;
                  for (let attempt = 0; attempt < 5; attempt += 1) {
                    const seqBefore = syncImgManifestSeqRef.current;
                    const tombVerBefore = syncImgTombstoneVersionRef.current;
                    snapMsgs = [...(messagesRef.current[String(existing.id)] ?? [])];
                    const syncImgKeys = await collectSyncImageTombstoneKeys(snapMsgs, {
                      contactId: existing.id,
                      contactFpr: contactPayload.fingerprint,
                    });
                    if (!isCurrent()) return;
                    const builtTomb =
                      syncImgKeys.size > 0
                        ? await buildEncryptedSyncImgTombstonesEntry(syncImgKeys, {
                            startEpoch,
                            wsEpoch,
                            writeToken,
                          })
                        : null;
                    if (!isCurrent()) return;
                    const retryNeeded = await withSyncImgTombstoneWriteLock(async () => {
                      if (!isCurrent()) return false;
                      const changed =
                        syncImgManifestSeqRef.current !== seqBefore ||
                        syncImgTombstoneVersionRef.current !== tombVerBefore;
                      if (changed && attempt < 4) {
                        return true;
                      }
                      let finalBuiltTomb = builtTomb;
                      if (changed) {
                        snapMsgs = [...(messagesRef.current[String(existing.id)] ?? [])];
                        const latestKeys = await collectSyncImageTombstoneKeys(snapMsgs, {
                          contactId: existing.id,
                          contactFpr: contactPayload.fingerprint,
                        });
                        if (!isCurrent()) return false;
                        finalBuiltTomb =
                          latestKeys.size > 0
                            ? await buildEncryptedSyncImgTombstonesEntry(latestKeys, {
                                startEpoch,
                                wsEpoch,
                                writeToken,
                              })
                            : null;
                        if (!isCurrent()) return false;
                      }
                      const delRes = await tauri.contactDeleteGuarded(existing.id, {
                        maxMessageCreatedAt: contactPayload.updatedAt - 1,
                        clockEntry,
                        tombstoneEntry: finalBuiltTomb?.entry ?? null,
                        expectedEpoch: wsEpoch || undefined,
                        expectedSessionToken: writeToken ?? undefined,
                      });
                      if (!isCurrent()) return false;
                      if (!delRes.deleted && delRes.reason === "newer_message") {
                        // DB 事务内检测到更晚到达的消息：完整保留联系人、全部消息与附件
                        shouldAck = true;
                        return false;
                      }
                      // deleted === true 或 reason === "not_found" 时，clockEntry 与 tombstoneEntry 均已随同事务原子落盘
                      setContactSyncClockMap(candidateClock);
                      if (finalBuiltTomb) {
                        collectedAnySyncImgKeys = true;
                        setPersistedSyncImgTombstonesMap(finalBuiltTomb.candidate);
                        for (const k of finalBuiltTomb.normalizedKeys) {
                          tombstonedStorageIdsRef.current.add(k);
                        }
                      }
                      if (delRes.deleted) {
                        contactsRef.current = contactsRef.current.filter((x) => x.id !== existing.id);
                        setContacts(contactsRef.current);
                      }
                      deletedCommitted = delRes.deleted;
                      shouldAck = true;
                      return false;
                    });
                    if (!isCurrent()) return;
                    if (!retryNeeded) {
                      done = true;
                      break;
                    }
                  }
                  if (!done) throw new Error("并发同步图片清单过多，已延后联系人删除以便重试");
                });
                if (!isCurrent()) return;
                if (deletedCommitted) {
                  contactsRef.current = contactsRef.current.filter((x) => x.id !== existing.id);
                  setContacts(contactsRef.current);
                  const { [String(existing.id)]: _removedRef, ...restRef } = messagesRef.current;
                  messagesRef.current = restRef;
                  setMessages((m) => {
                    const { [String(existing.id)]: _removed, ...rest } = m;
                    return rest;
                  });
                  pruneConversationReadWatermark(`chat:${existing.id}`);
                  setView((v) => (v && v.type === "chat" && v.contactId === existing.id ? null : v));
                  await cleanupAttachmentsFromMessages(snapMsgs, {
                    contactId: existing.id,
                    contactFpr: contactPayload.fingerprint,
                    skipTombstonePersist: true,
                  }).catch(() => {});
                } else if (shouldAck && collectedAnySyncImgKeys) {
                  // reason === "not_found" 且墓碑已随同事务提交：清理残留传输检查点
                  await cleanupAttachmentsFromMessages([], {
                    contactFpr: contactPayload.fingerprint,
                    skipTombstonePersist: true,
                  }).catch(() => {});
                }
                if (shouldAck && isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
                return;
              }
              // R3-P2-01 & R5-P2-02 & R5-P2-03: 联系人已不在本地时的重放删除——严格读取 fileTransferList（不吞错）、
              // 通过单事务 settingsBatchSetGuarded 原子提交（严禁任何非原子 settings_set 降级回退）后再清理检查点并 ACK
              let absentHadTombstones = false;
              await withContactClockWriteLock(async () => {
                if (!isCurrent()) return;
                const candidateClock = new Map(contactSyncClockRef.current);
                candidateClock.set(contactPayload.fingerprint, {
                  lastUpdatedAt: contactPayload.updatedAt,
                  deletedAt: contactPayload.updatedAt,
                });
                const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
                if (!isCurrent()) return;
                for (let attempt = 0; attempt < 5; attempt += 1) {
                  const seqBefore = syncImgManifestSeqRef.current;
                  const tombVerBefore = syncImgTombstoneVersionRef.current;
                  const absentSyncImgKeys = await collectSyncImageTombstoneKeys([], {
                    contactFpr: contactPayload.fingerprint,
                  });
                  if (!isCurrent()) return;
                  const builtTomb =
                    absentSyncImgKeys.size > 0
                      ? await buildEncryptedSyncImgTombstonesEntry(absentSyncImgKeys, {
                          startEpoch,
                          wsEpoch,
                          writeToken,
                        })
                      : null;
                  if (!isCurrent()) return;
                  const retryNeeded = await withSyncImgTombstoneWriteLock(async () => {
                    if (!isCurrent()) return false;
                    const changed =
                      syncImgManifestSeqRef.current !== seqBefore ||
                      syncImgTombstoneVersionRef.current !== tombVerBefore;
                    if (changed && attempt < 4) {
                      return true;
                    }
                    let finalBuiltTomb = builtTomb;
                    if (changed) {
                      const latestKeys = await collectSyncImageTombstoneKeys([], {
                        contactFpr: contactPayload.fingerprint,
                      });
                      if (!isCurrent()) return false;
                      finalBuiltTomb =
                        latestKeys.size > 0
                          ? await buildEncryptedSyncImgTombstonesEntry(latestKeys, {
                              startEpoch,
                              wsEpoch,
                              writeToken,
                            })
                          : null;
                      if (!isCurrent()) return false;
                    }
                    if (finalBuiltTomb) {
                      if (!wsEpoch) {
                        throw new Error("工作区代次未就绪，已拒绝非原子多键写入");
                      }
                      // R5-P2-03: 绝不对 UnknownError 等存储故障降级为逐条非原子 settings_set，严格 fail-closed！
                      await tauri.settingsBatchSetGuarded([finalBuiltTomb.entry, clockEntry], wsEpoch, false);
                      if (!isCurrent()) return false;
                      setPersistedSyncImgTombstonesMap(finalBuiltTomb.candidate);
                      for (const k of finalBuiltTomb.normalizedKeys) {
                        tombstonedStorageIdsRef.current.add(k);
                      }
                      absentHadTombstones = true;
                    } else {
                      await tauri.settingsSet(
                        clockEntry.key,
                        clockEntry.value,
                        wsEpoch || undefined,
                        writeToken ?? undefined,
                      );
                      if (!isCurrent()) return false;
                    }
                    setContactSyncClockMap(candidateClock);
                    return false;
                  });
                  if (!isCurrent()) return;
                  if (!retryNeeded) break;
                }
              });
              if (!isCurrent()) return;
              if (absentHadTombstones) {
                await cleanupAttachmentsFromMessages([], {
                  contactFpr: contactPayload.fingerprint,
                  skipTombstonePersist: true,
                }).catch(() => {});
              }
              if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }

            if (clock?.deletedAt && contactPayload.updatedAt <= clock.deletedAt) {
              if (typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }

            const rawPub = contactPayload.publicKey ?? "";
            const insp = inspectKeyMaterial(rawPub);
            if (insp.kind === "empty" || insp.kind === "invalid") {
              if (typeof queueId === "number") boundClient.ack([queueId]);
              return;
            }
            let validatedName = contactPayload.name?.trim() || "";
            if (insp.kind === "bundle-v2") {
              const check = await verifyBundleIntegrity(insp.bundle, {
                expectedFpr: contactPayload.fingerprint,
                requirePgpSig: true,
              });
              if (!isCurrent()) return;
              if (!check.ok) {
                if (typeof queueId === "number") boundClient.ack([queueId]);
                return;
              }
              if (!validatedName) {
                const info = await pgp.inspectPublicKey(insp.bundle.pgp).catch(() => null);
                if (!isCurrent()) return;
                validatedName = info?.name || info?.keyId || contactPayload.fingerprint.slice(0, 8);
              }
            } else {
              const info = await pgp.inspectPublicKey(insp.pgpArmor).catch(() => null);
              if (!isCurrent()) return;
              if (!info || normalizeFpr(info.fingerprint) !== contactPayload.fingerprint) {
                if (typeof queueId === "number") boundClient.ack([queueId]);
                return;
              }
              if (!validatedName) {
                validatedName = info.name || info.keyId || contactPayload.fingerprint.slice(0, 8);
              }
            }

            let shouldAck = false;
            let createdContact: Contact | null = null;
            let updatedContact: Contact | null = null;
            let anchorMismatchName: string | null = null;
            // P1-06: 单事务原子提交联系人记录 + 加密同步时钟，失败整体回滚且绝不更新内存或提前 ACK
            await withContactClockWriteLock(async () => {
              if (!isCurrent()) return;
              const curClock = contactSyncClockRef.current.get(contactPayload.fingerprint);
              const curLatestTs = curClock ? Math.max(curClock.lastUpdatedAt, curClock.deletedAt ?? 0) : 0;
              if (contactPayload.updatedAt <= curLatestTs) {
                shouldAck = true;
                return;
              }
              if (curClock?.deletedAt && contactPayload.updatedAt <= curClock.deletedAt) {
                shouldAck = true;
                return;
              }
              const freshList = await tauri.contactsList();
              if (!isCurrent()) return;
              const targetExisting = freshList.find((c) => normalizeFpr(c.fingerprint) === contactPayload.fingerprint);
              const candidateClock = new Map(contactSyncClockRef.current);
              candidateClock.set(contactPayload.fingerprint, { lastUpdatedAt: contactPayload.updatedAt });

              if (!targetExisting) {
                const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
                if (!isCurrent()) return;
                const created = await tauri.contactAdd(
                  {
                    name: validatedName,
                    publicKey: rawPub,
                    fingerprint: contactPayload.fingerprint,
                    verified: Boolean(contactPayload.verified),
                    createdAt: contactPayload.createdAt ?? contactPayload.updatedAt,
                  },
                  wsEpoch || undefined,
                  writeToken ?? undefined,
                  clockEntry,
                );
                if (!isCurrent()) return;
                setContactSyncClockMap(candidateClock);
                createdContact = created;
                shouldAck = true;
                return;
              }

              const existingInsp = inspectKeyMaterial(targetExisting.publicKey);
              let nextPub = targetExisting.publicKey ?? rawPub;
              if (existingInsp.kind === "bundle-v2") {
                // P1-06: 已有 BundleV2 联系人绝不接受经典 PGP、不一致 PQ 身份锚或更低代次的事件——整体拒绝，绝不改写 verified/name
                if (insp.kind !== "bundle-v2") {
                  shouldAck = true;
                  return;
                }
                const oldAnchor = pqIdentityAnchor(existingInsp.bundle);
                const newAnchor = pqIdentityAnchor(insp.bundle);
                if (oldAnchor !== newAnchor) {
                  anchorMismatchName = targetExisting.name;
                  shouldAck = true;
                  return;
                }
                if ((insp.bundle.gen ?? 1) < (existingInsp.bundle.gen ?? 1)) {
                  shouldAck = true;
                  return;
                }
                nextPub = rawPub;
              } else {
                nextPub = rawPub;
              }
              const nextName = contactPayload.name?.trim() || targetExisting.name;
              const nextVerified =
                typeof contactPayload.verified === "boolean" ? contactPayload.verified : targetExisting.verified;
              const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
                startEpoch,
                wsEpoch,
                writeToken,
              });
              if (!isCurrent()) return;
              if (
                nextPub !== targetExisting.publicKey ||
                nextName !== targetExisting.name ||
                nextVerified !== targetExisting.verified
              ) {
                const updated = await tauri.contactUpdate(
                  {
                    ...targetExisting,
                    name: nextName,
                    publicKey: nextPub,
                    verified: nextVerified,
                  },
                  wsEpoch || undefined,
                  writeToken ?? undefined,
                  clockEntry,
                );
                if (!isCurrent()) return;
                setContactSyncClockMap(candidateClock);
                updatedContact = updated;
                shouldAck = true;
              } else {
                await tauri.settingsSet(
                  clockEntry.key,
                  clockEntry.value,
                  wsEpoch || undefined,
                  writeToken ?? undefined,
                );
                if (!isCurrent()) return;
                setContactSyncClockMap(candidateClock);
                shouldAck = true;
              }
            });
            if (!isCurrent()) return;
            if (anchorMismatchName) {
              toast(`安全提示：忽略了来自其他设备的联系人「${anchorMismatchName}」异常 PQ 身份锚变更`, "error");
            }
            if (createdContact) {
              const created = createdContact as Contact;
              if (!contactsRef.current.some((c) => c.id === created.id)) {
                contactsRef.current = [...contactsRef.current, created];
                setContacts(contactsRef.current);
              }
              setMessages((m) => ({ ...m, [String(created.id)]: m[String(created.id)] ?? [] }));
              drainPendingRelayMessages({ senderFpr: contactPayload.fingerprint });
              drainPendingSyncMessages({ peerFpr: contactPayload.fingerprint });
            } else if (updatedContact) {
              const updated = updatedContact as Contact;
              contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
              setContacts(contactsRef.current);
            }
            if (shouldAck && isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
          });
        } catch {
          // 落盘失败时不 ACK
        }
        return;
      }

      if (payload.kind === "pigeon-sync-out-attachment") {
        let targetContactId: number | null = null;
        let targetGroupId: string | null = null;
        let msgKey = "";
        let convKey = "";
        if (payload.targetType === "dm" && payload.peerFpr) {
          const peerContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === payload.peerFpr);
          if (!peerContact) {
            const peerClock = contactSyncClockRef.current.get(payload.peerFpr);
            if (peerClock?.deletedAt) {
              // R5-P2-01: 联系人已删除且含删除墓碑，持久化该同步图片墓碑并 ACK 过期清单，确保后续晚到分片跨锁屏也能即刻 ACK
              const staleImgKey = `${payload.originDeviceId}:${payload.attachment.fileId}`;
              try {
                await persistSyncImgTombstones([staleImgKey, payload.attachment.fileId], {
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
                if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
              } catch {
                // 墓碑持久化失败时不 ACK，等待重试
              }
              return;
            }
            bufferSync({ peerFpr: payload.peerFpr });
            return;
          }
          targetContactId = peerContact.id;
          msgKey = String(peerContact.id);
          convKey = `c:${peerContact.id}`;
        } else if (payload.targetType === "group" && payload.groupId) {
          const grp = groupsRef.current.find((g) => g.id === payload.groupId);
          if (!grp) {
            bufferSync({ groupId: payload.groupId });
            return;
          }
          targetGroupId = grp.id;
          msgKey = grp.id;
          convKey = `g:${grp.id}`;
        } else {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }

        const localStorageId = deriveLocalStorageId(myFpr, payload.attachment.fileId, { conversationKey: convKey });
        const imgKey = `${payload.originDeviceId}:${payload.attachment.fileId}`;
        if (
          tombstonedStorageIdsRef.current.has(localStorageId) ||
          tombstonedStorageIdsRef.current.has(imgKey) ||
          tombstonedStorageIdsRef.current.has(payload.attachment.fileId)
        ) {
          if (typeof queueId === "number") boundClient.ack([queueId]);
          return;
        }
        try {
          const descBody = encodeAttachmentMessage({
            fileId: payload.attachment.fileId,
            storageId: localStorageId,
            name: payload.attachment.name,
            mime: payload.attachment.mime,
            size: payload.attachment.size,
            sha256: payload.attachment.sha256,
            totalChunks: payload.attachment.totalChunks,
            ...(payload.attachment.caption ? { caption: payload.attachment.caption } : {}),
            syncedFromOtherDevice: true,
          });
          // R6-P2-01: 所有慢本地加密（"msg" 与 "file-transfer"）均在墓碑写锁外完成，
          // 再统一进入 withSyncImgTombstoneWriteLock 校验所属会话存活并原子提交消息与传输检查点；
          // 若所属联系人/群聊在加密挂起期间被并发删除，则零孤儿消息写入并直接持久化同步图片墓碑后再 ACK！
          const encBody = await encryptMessageBody(descBody);
          if (!isCurrent()) return;

          const normPeerFpr = payload.peerFpr ? normalizeFpr(payload.peerFpr) : "";
          const isOwnerStillAlive = () => {
            if (
              tombstonedStorageIdsRef.current.has(localStorageId) ||
              tombstonedStorageIdsRef.current.has(imgKey) ||
              tombstonedStorageIdsRef.current.has(payload.attachment.fileId)
            ) {
              return false;
            }
            if (targetContactId !== null) {
              return contactsRef.current.some(
                (c) => c.id === targetContactId && (!normPeerFpr || normalizeFpr(c.fingerprint) === normPeerFpr),
              );
            }
            if (targetGroupId !== null) {
              return groupsRef.current.some((g) => g.id === targetGroupId);
            }
            return false;
          };

          const wantsInlineSync = Boolean(
            payload.hasInlineImageSync &&
              payload.fileKeyB64 &&
              settingsRef.current.syncSmallImages !== false &&
              incomingSyncImagesRef.current.size < MAX_INFLIGHT_SYNC_IMAGES,
          );

          if (!wantsInlineSync) {
            let persistFailed = false;
            await withSyncImgTombstoneWriteLock(async () => {
              if (!isCurrent()) return;
              if (!isOwnerStillAlive()) {
                if (payload.hasInlineImageSync) {
                  try {
                    await commitSyncImgTombstonesLocked([imgKey, localStorageId, payload.attachment.fileId], {
                      startEpoch,
                      wsEpoch,
                      writeToken,
                    });
                  } catch {
                    persistFailed = true;
                  }
                }
                return;
              }
              const insertRes = await tauri.messageAddIfAbsent(
                {
                  contactId: targetContactId,
                  groupId: targetGroupId,
                  direction: "out",
                  body: encBody,
                  msgId: payload.msgId,
                  blocks: [],
                  signatureOk: true,
                  status: "sent",
                  senderFpr: myFpr,
                  channel: "relay",
                  createdAt: payload.createdAt,
                },
                wsEpoch || undefined,
                writeToken ?? undefined,
              );
              if (!isCurrent()) return;
              if (insertRes.inserted) {
                if (payload.hasInlineImageSync) {
                  syncImgManifestSeqRef.current += 1;
                }
                insertMessageSorted(msgKey, { ...insertRes.message, body: descBody });
              }
            });
            if (persistFailed) return;
            if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
            return;
          }

          let persistFailed = false;
          // P1-14 & R5-P2-01 & R6-P2-01: 在按传输串行锁内先恢复检查点并在锁外完成加密，再进入墓碑锁校验存活并统一落盘
          await withSyncImageLock(imgKey, async () => {
            const attInfo = await tauri.attachmentInfo(localStorageId).catch(() => ({ exists: false, verified: false }));
            if (!isCurrent()) return;
            const alreadyVerified = Boolean(attInfo.exists && (attInfo as { verified?: boolean }).verified);

            const restored = alreadyVerified
              ? undefined
              : await restoreSyncImageCheckpoint(
                  imgKey,
                  payload.originDeviceId,
                  payload.attachment.fileId,
                  { isCurrent, wsEpoch, writeToken },
                );
            if (!isCurrent()) return;
            if (restored === null) {
              // 已有对应传输因损坏/已删被拒绝恢复：仍检查是否需在已删情况下补记墓碑
              await withSyncImgTombstoneWriteLock(async () => {
                if (!isCurrent() || isOwnerStillAlive()) return;
                try {
                  await commitSyncImgTombstonesLocked([imgKey, localStorageId, payload.attachment.fileId], {
                    startEpoch,
                    wsEpoch,
                    writeToken,
                  });
                } catch {
                  persistFailed = true;
                }
              });
              return;
            }

            const fileKey = unb64(payload.fileKeyB64!);
            let candidateState:
              | {
                  originDeviceId: string;
                  fileId: string;
                  localStorageId: string;
                  fileKey: Uint8Array;
                  meta: SyncOutAttachmentPayload["attachment"];
                  receivedChunks: Set<number>;
                  contactId: number | null;
                  groupId: string | null;
                  peerFpr: string | null;
                }
              | null = null;
            let encryptedTransferPayload: string | null = null;

            if (!alreadyVerified && !restored) {
              candidateState = {
                originDeviceId: payload.originDeviceId,
                fileId: payload.attachment.fileId,
                localStorageId,
                fileKey,
                meta: payload.attachment,
                receivedChunks: new Set<number>(),
                contactId: targetContactId,
                groupId: targetGroupId,
                peerFpr: payload.peerFpr ?? null,
              };
              const payloadJson = JSON.stringify({
                kind: "sync-image",
                originDeviceId: candidateState.originDeviceId,
                fileId: candidateState.fileId,
                localStorageId: candidateState.localStorageId,
                fileKeyB64: b64(candidateState.fileKey),
                meta: candidateState.meta,
                receivedChunks: [],
                peerFpr: candidateState.peerFpr,
              });
              try {
                encryptedTransferPayload = await pqSession.encryptLocalStringWithSession(
                  null,
                  payloadJson,
                  "file-transfer",
                );
              } catch {
                zeroizeBytes(fileKey);
                persistFailed = true;
                return;
              }
              if (!isCurrent()) {
                zeroizeBytes(fileKey);
                return;
              }
            } else {
              zeroizeBytes(fileKey);
            }

            let ownerAliveOnCommit = false;
            await withSyncImgTombstoneWriteLock(async () => {
              if (!isCurrent()) {
                if (candidateState) zeroizeBytes(candidateState.fileKey);
                return;
              }
              if (!isOwnerStillAlive()) {
                if (candidateState) zeroizeBytes(candidateState.fileKey);
                // R7-P2-01 防御纵深：先持久化同步图片墓碑，成功后再删除本地残余检查点与附件，避免墓碑写失败时丢失续传记录
                try {
                  await commitSyncImgTombstonesLocked([imgKey, localStorageId, payload.attachment.fileId], {
                    startEpoch,
                    wsEpoch,
                    writeToken,
                  });
                } catch {
                  persistFailed = true;
                  return;
                }
                if (restored) {
                  zeroizeBytes(restored.fileKey);
                  if (incomingSyncImagesRef.current.get(imgKey) === restored) {
                    incomingSyncImagesRef.current.delete(imgKey);
                  }
                  await tauri.fileTransferDelete(localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
                  await tauri.attachmentDelete(localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
                }
                return;
              }

              // 所属联系人/群聊存活：先写入消息，再落盘新传输检查点（任一失败回滚且绝不 ACK）
              const insertRes = await tauri.messageAddIfAbsent(
                {
                  contactId: targetContactId,
                  groupId: targetGroupId,
                  direction: "out",
                  body: encBody,
                  msgId: payload.msgId,
                  blocks: [],
                  signatureOk: true,
                  status: "sent",
                  senderFpr: myFpr,
                  channel: "relay",
                  createdAt: payload.createdAt,
                },
                wsEpoch || undefined,
                writeToken ?? undefined,
              );
              if (!isCurrent()) {
                if (candidateState) zeroizeBytes(candidateState.fileKey);
                return;
              }

              if (candidateState && encryptedTransferPayload) {
                try {
                  await tauri.fileTransferUpsert(
                    {
                      storageId: candidateState.localStorageId,
                      fileId: candidateState.fileId,
                      senderFpr: myFpr,
                      direction: "out",
                      contactId: candidateState.contactId,
                      groupId: candidateState.groupId,
                      status: "sync-receiving",
                      verified: false,
                      payload: encryptedTransferPayload,
                      updatedAt: Date.now(),
                    },
                    wsEpoch || undefined,
                    writeToken ?? undefined,
                  );
                } catch {
                  zeroizeBytes(candidateState.fileKey);
                  if (insertRes.inserted && isCurrent()) {
                    await tauri.messageDelete(insertRes.message.id, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
                  }
                  persistFailed = true;
                  return;
                }
                syncImgManifestSeqRef.current += 1;
                incomingSyncImagesRef.current.set(imgKey, candidateState);
              } else if (restored) {
                const compatible =
                  restored.localStorageId === localStorageId &&
                  restored.meta.sha256 === payload.attachment.sha256 &&
                  restored.meta.size === payload.attachment.size &&
                  restored.meta.totalChunks === payload.attachment.totalChunks;
                if (!compatible) {
                  // 不兼容的重复清单：保留已有检查点与消息
                }
              }

              if (insertRes.inserted) {
                if (payload.hasInlineImageSync) {
                  syncImgManifestSeqRef.current += 1;
                }
                insertMessageSorted(msgKey, { ...insertRes.message, body: descBody });
              }
              ownerAliveOnCommit = true;
            });

            if (persistFailed || !isCurrent()) return;
            if (!ownerAliveOnCommit) {
              const staleBuffered = pendingSyncImgChunksRef.current.get(imgKey);
              if (staleBuffered) {
                pendingSyncImgChunksRef.current.delete(imgKey);
                for (const item of staleBuffered) {
                  pendingSyncImgBytesRef.current = Math.max(
                    0,
                    pendingSyncImgBytesRef.current - Math.ceil((item.payload.ctB64.length * 3) / 4),
                  );
                  if (
                    item.client === boundClient &&
                    item.connGen === startConnGen &&
                    typeof item.queueId === "number" &&
                    isCurrent()
                  ) {
                    boundClient.ack([item.queueId]);
                  }
                }
              }
              return;
            }

            const buffered = pendingSyncImgChunksRef.current.get(imgKey);
            if (buffered) {
              pendingSyncImgChunksRef.current.delete(imgKey);
              for (const item of buffered) {
                pendingSyncImgBytesRef.current = Math.max(
                  0,
                  pendingSyncImgBytesRef.current - Math.ceil((item.payload.ctB64.length * 3) / 4),
                );
                if (item.client === boundClient && item.connGen === startConnGen && isCurrent()) {
                  await finalizeSyncImageChunk(
                    item.payload,
                    item.queueId,
                    isCurrent,
                    boundClient,
                    wsEpoch,
                    writeToken,
                    true,
                  );
                }
              }
            }
          });
          if (persistFailed) return;

          if (isCurrent() && typeof queueId === "number") boundClient.ack([queueId]);
        } catch {
          // 落盘失败时不 ACK
        }
        return;
      }

      if (payload.kind === "pigeon-sync-img-chunk") {
        await finalizeSyncImageChunk(payload, queueId, isCurrent, boundClient, wsEpoch, writeToken);
      }
    },
    [
      buildEncryptedContactClockEntry,
      buildEncryptedSyncImgTombstonesEntry,
      cleanupAttachmentsFromMessages,
      collectSyncImageTombstoneKeys,
      commitSyncImgTombstonesLocked,
      drainPendingRelayMessages,
      drainPendingSyncMessages,
      encryptMessageBody,
      finalizeSyncImageChunk,
      handleHistorySyncPayload,
      insertMessageSorted,
      isLocalCryptoReady,
      persistSyncImgTombstones,
      pruneConversationReadWatermark,
      refreshMyBundle,
      requestRelayKeyLookupOnce,
      restoreSyncImageCheckpoint,
      setContactSyncClockMap,
      setPersistedSyncImgTombstonesMap,
      toast,
      withContactClockWriteLock,
      withContactFprLock,
      withSyncImageLock,
      withSyncImgTombstoneWriteLock,
    ],
  );
  handleSelfSyncMessageRef.current = handleSelfSyncMessage;

  const lockInternal = useCallback(
    (broadcastLock: boolean) => {
      // P0-02 & P1-02 & P0-08 & NEW8-P1-01: 先吊销活跃写会话令牌并递增会话代次、中止全部在途请求，确保任何晚到的异步回调都不会污染锁定态或新会话
      endActiveWriteSession(activeWriteTokenRef.current);
      activeWriteTokenRef.current = null;
      sessionEpochRef.current += 1;
      unlockedRef.current = false;
      resetUpdates();
      for (const ctrl of inFlightAbortersRef.current) ctrl.abort();
      inFlightAbortersRef.current.clear();
      clearStartupTimers();
      clearPendingAcks();
      clearPendingRelayMessages();
      clearSyncRuntimeBuffers();
      for (const ctrl of fileAbortersRef.current.values()) ctrl.abort();
      fileAbortersRef.current.clear();
      for (const item of outboundRelayAbortersRef.current.values()) item.abortCtrl.abort();
      outboundRelayAbortersRef.current.clear();
      clearBypassDownloadScheduler();
      activeFileTransfersRef.current = 0;
      earlyDeliveredReceiptsRef.current.clear();
      pendingAttachmentPersistSeqRef.current = 0;
      pendingAttachmentPersistCommittedSeqRef.current = 0;
      pendingAttachmentPersistRunningRef.current = null;
      pendingAttachmentPersistRetryCountRef.current = 0;
      if (pendingAttachmentPersistRetryTimerRef.current) {
        clearTimeout(pendingAttachmentPersistRetryTimerRef.current);
        pendingAttachmentPersistRetryTimerRef.current = null;
      }
      if (pendingAttachmentDeferredRetryTimerRef.current) {
        clearTimeout(pendingAttachmentDeferredRetryTimerRef.current);
        pendingAttachmentDeferredRetryTimerRef.current = null;
      }
      pendingAttachmentDeferredRetryCountRef.current = 0;
      pendingAttachmentDeferredFlushingRef.current.clear();
      pendingAttachmentFallbackWriteChainRef.current.clear();
      pendingAttachmentDeferredQueuedRef.current.clear();
      if (pendingAttachmentDeletionsRetryTimerRef.current) {
        clearTimeout(pendingAttachmentDeletionsRetryTimerRef.current);
        pendingAttachmentDeletionsRetryTimerRef.current = null;
      }
      pendingAttachmentDeletionsRetryCountRef.current = 0;
      pendingAttachmentDeletionsRef.current.clear();
      void clearPendingAttachmentDelivery();
      setRelayQueueStats(null);
      setRelayQueueStatsUpdatedAt(null);
      contactBundleRefreshedAtRef.current.clear();
      contactBundleLastConfirmedAtRef.current.clear();
      inFlightPreSendBundleRefreshRef.current.clear();
      for (const ctrl of statusPollAbortersRef.current.values()) ctrl.abort();
      statusPollAbortersRef.current.clear();
      statusPollInFlightRef.current.clear();
      relayConfigSeqRef.current += 1;
      relayConnGenRef.current += 1;
      relayVisibilitySeqRef.current += 1;
      relayExplicitDiscoverableRef.current = null;
      relayVisibilityMapRef.current.clear();
      relayHiddenRef.current = false;
      relayPublishedBundlesRef.current.clear();
      relayPendingBundleSyncRef.current = null;
      tombstonedStorageIdsRef.current.clear();
      setPersistedSyncImgTombstonesMap(new Map());
      setContactSyncClockMap(new Map());
      fileSlotQueueRef.current.clear();
      deletedConvEventsRef.current = [];
      incomingFilesRef.current.clear();
      autoResumedBypassKeysRef.current.clear();
      incomingOutOfOrderRef.current.clear();
      incomingOutOfOrderBytesRef.current = 0;
      processedControlIdsRef.current.clear();
      completedChunkKeysRef.current.clear();
      relayClientRef.current?.disconnect();
      relayClientRef.current = null;
      endpointManagerRef.current?.disconnectAll();
      endpointManagerRef.current = null;
      endpointManagerSessionRef.current = null;
      if (presenceTimerRef.current) {
        clearInterval(presenceTimerRef.current);
        presenceTimerRef.current = null;
      }
      pgp.lockIdentity();
      pqMetaRef.current = null;
      myBundleRef.current = null;
      bundlePgpSigRef.current = null;
      sessionPassRef.current = "";
      sessionTokensRef.current.clear();
      outgoingTargetMapRef.current.clear();
      // P1-01 & P1-02: 锁定时彻底清除内存中的身份 PII 与全部业务状态、通知和视图
      identityRef.current = null;
      setIdentity(null);
      contactsRef.current = [];
      groupsRef.current = [];
      messagesRef.current = {};
      readWatermarksRef.current = {};
      readWatermarksReadyRef.current = false;
      readWatermarkPendingPersistRef.current = false;
      historySyncedMsgIdsRef.current.clear();
      roomEndpointsRef.current = [];
      roomRuntimesRef.current = {};
      myCertsRef.current = [];
      myRevocationsRef.current = [];
      setUnlocked(false);
      setContacts([]);
      setGroups([]);
      setMessages({});
      setReadWatermarks({});
      setReadWatermarksReady(false);
      setPartials([]);
      setMyCerts([]);
      setMyRevocations([]);
      setRoomEndpoints([]);
      setRoomRuntimes({});
      setFileTransfers({});
      setView(null);
      setRelayStatus("disconnected");
      setRelayError(null);
      setRelayConnGen(relayConnGenRef.current);
      relaySecretRef.current = "";
      setRelaySecret("");
      setRelayHiddenState(false);
      setRelayServerHidden(null);
      setRelayDirectoryEnabled(null);
      setRelayVisibilityBusy(false);
      setRelayVisibilityMap({});
      setOnlineFprs([]);
      deviceIdRef.current = "";
      deviceNameRef.current = "";
      relayDeviceSyncEnabledRef.current = false;
      relayDeviceCountRef.current = 0;
      setDeviceId("");
      setDeviceName("");
      setRelayDeviceSyncEnabled(false);
      setRelayDeviceCount(0);
      setRelayDevices([]);
      setRelayStaleBundleInfoSynced(null);
      pendingRelayInviteRef.current = null;
      staleBundleNotifiedRef.current = null;
      pushWebhookUrlRef.current = "";
      pushWebhookKindRef.current = "bark";
      pushWebhookSyncedRelayUrlRef.current = "";
      serverPushEnabledRef.current = false;
      setPushWebhookUrl("");
      setPushWebhookKind("bark");
      setPushWakeupSupported(false);
      setPushWakeupEnabledOnServer(false);
      setRelayBlobBypass({ enabled: false, maxBytes: 0 });
      setRelayQueueStats(null);
      prekeyLastRotatedAtRef.current = 0;
      setPrekeyLastRotatedAt(0);
      autoRotateSeqRef.current += 1;
      autoRotateInFlightRunRef.current = null;
      pruneRetiringSeqRef.current += 1;
      pruneRetiringInFlightRunRef.current = null;
      readReceiptWatermarksRef.current = {};
      sentReadReceiptMsgIdsRef.current.clear();
      pendingReadReceiptsRef.current.clear();
      if (readReceiptTimerRef.current) {
        clearTimeout(readReceiptTimerRef.current);
        readReceiptTimerRef.current = null;
      }
      roomBoundDmFprsRef.current.clear();
      persistedRoomBoundDmFprsRef.current.clear();
      roomBoundGroupIdsRef.current.clear();
      persistedRoomBoundGroupIdsRef.current.clear();
      unverifiedImportedGroupIdsRef.current.clear();
      setUnverifiedImportedGroupIds([]);
      contactSyncClockRef.current.clear();
      clearToasts();
      if (broadcastLock) {
        broadcastWorkspaceEvent("lock", workspaceEpochRef.current);
      }
    },
    [broadcastWorkspaceEvent, clearPendingAcks, clearPendingRelayMessages, clearSyncRuntimeBuffers, clearStartupTimers, clearToasts, resetUpdates],
  );

  const lock = useCallback(() => {
    lockInternal(true);
  }, [lockInternal]);

  // ---------- 密钥轮换 / 自吊销 / 组织证书 ----------

  const rotateKeys = useCallback(async (opts?: { graceDays?: number; silent?: boolean; auto?: boolean; minIntervalMs?: number; confirmEvictRetiring?: boolean }) => {
    return withIdentityLock(async () => {
      const startEpoch = sessionEpochRef.current;
      const curId = identityRef.current;
      const curMeta = pqMetaRef.current;
      const snapWsEpoch = workspaceEpochRef.current;
      if (!curMeta || !curId || !unlockedRef.current || !pqSession.isPqUnlocked()) throw new Error("PQ 密钥未就绪");
      // M-3: 在身份锁内按最新权威代次复核 8 代淘汰上限，防止连点/并发排队绕过二次确认提前淘汰旧宽限期代次
      if (!opts?.auto && !opts?.confirmEvictRetiring && (curMeta.retiringCount ?? 0) >= 8) {
        throw new Error("本机已保留 8 个历史封装代次（达上限），继续滚动将提前淘汰最旧宽限期代次，请确认后再试");
      }
      const startPolicyVersion = prekeyPolicyVersionRef.current;
      const rawGrace = opts?.graceDays ?? settingsRef.current.prekeyGraceDays ?? 14;
      const graceDays = Math.min(30, Math.max(1, Math.floor(Number(rawGrace) || 14)));
      const checkAutoGate = (meta: pqSession.PqPublicMeta): boolean => {
        if (!opts?.auto) return true;
        // I-9: 自动轮换落盘前复核实时偏好版本与实时宽限期，用户中途关闭轮换或修改宽限期则放弃暂存并等待重调度
        if (prekeyPolicyVersionRef.current !== startPolicyVersion) return false;
        const liveAutoDays = settingsRef.current.autoRotatePrekeyDays ?? 7;
        if (liveAutoDays <= 0) return false;
        const liveGraceDays = Math.min(30, Math.max(1, Math.floor(Number(settingsRef.current.prekeyGraceDays ?? 14) || 14)));
        if (liveGraceDays !== graceDays) return false;
        if (
          activeFileTransfersRef.current > 0 ||
          bypassDownloadsInFlightRef.current.size > 0 ||
          fileAbortersRef.current.size > 0
        ) {
          return false;
        }
        if (
          !relayUrlRef.current ||
          relayStatusRef.current !== "online" ||
          !relayDeviceSyncEnabledRef.current ||
          relayDeviceCountRef.current !== 1 ||
          relayStaleBundleInfoRef.current
        ) {
          return false;
        }
        const liveIntervalMs = liveAutoDays * 86_400_000;
        const intervalMs =
          opts.minIntervalMs !== undefined ? Math.max(liveIntervalMs, opts.minIntervalMs) : liveIntervalMs;
        if (intervalMs <= 0) return false;
        const lastTs = Math.max(
          prekeyLastRotatedAtRef.current || 0,
          meta.kemCreatedAt || 0,
          meta.createdAt || 0,
        );
        return lastTs > 0 && Date.now() - lastTs >= intervalMs;
      };
      if (!checkAutoGate(curMeta)) return;
      const now = Date.now();
      const prevSig = bundlePgpSigRef.current;
      const stagedRot = await pqSession.stageRotateKem(sessionPassRef.current, graceDays, now);
      let pqCommitted = false;
      try {
        const nextSig = await ensureMyBundlePgpSig(curId, stagedRot.meta);
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          bundlePgpSigRef.current = prevSig;
          throw new Error("会话已锁定，封装钥轮换已中止");
        }
        const nextBundle = await refreshMyBundle(stagedRot.stagedHandle, {
          id: curId,
          meta: stagedRot.meta,
          pgpSig: nextSig,
        });
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          bundlePgpSigRef.current = prevSig;
          throw new Error("会话已锁定，封装钥轮换已中止");
        }
        // I-5: Argon2id/重签耗时结束后、落盘前再次复核单设备在线与周期门禁，封堵多设备加入/断线竞态
        if (!checkAutoGate(curMeta)) {
          bundlePgpSigRef.current = prevSig;
          return;
        }
        // P0-02 & NEW-P0-03: 先原子持久化成功，再在最终同步门禁通过后才提交内存与 Rust 活动会话引用
        const updated = { ...curId, pqKeys: stagedRot.pqKeysRef };
        let committedId: Identity;
        let committedEpoch = snapWsEpoch;
        try {
          const guarded = await tauri.identityUpdateGuarded(updated, snapWsEpoch);
          committedId = guarded.identity;
          committedEpoch = guarded.workspaceEpoch;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/unknown|unsupported|未实现|未知/i.test(msg)) {
            committedId = await tauri.identitySave(updated);
          } else {
            throw err;
          }
        }
        // P0-02 & NEW-P0-03 & NEW5-P1-02: 写库返回后必须重新读取持久门禁；若门禁重读本身失败同样视作不确定态强制锁定，绝不残留旧密钥会话
        let latestGate: IdentityGateStatus;
        try {
          latestGate = await fetchGateStatus();
        } catch (gateErr) {
          lockInternal(false);
          const fallbackGate = await fetchGateStatus().catch(() => null);
          if (fallbackGate) {
            workspaceEpochRef.current = fallbackGate.workspaceEpoch;
            setGateStatus(fallbackGate);
          } else if (committedEpoch) {
            workspaceEpochRef.current = committedEpoch;
          }
          throw gateErr;
        }
        if (!latestGate.exists) {
          lockInternal(false);
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          throw new Error("身份已在其他窗口被清理，封装钥轮换已中止");
        }
        if (
          sessionEpochRef.current !== startEpoch ||
          !unlockedRef.current ||
          (committedEpoch && latestGate.workspaceEpoch !== committedEpoch)
        ) {
          if (sessionEpochRef.current === startEpoch && unlockedRef.current) {
            lockInternal(false);
          } else {
            pgp.lockIdentity();
          }
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          broadcastWorkspaceEvent("identity-changed", latestGate.workspaceEpoch);
          return;
        }
        const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedRot.stagedHandle);
        pqCommitted = true;
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          pgp.lockIdentity();
          return;
        }
        bundlePgpSigRef.current = nextSig;
        workspaceEpochRef.current = committedEpoch;
        identityRef.current = committedId;
        setIdentity(committedId);
        setGateStatus(latestGate);
        if (readWatermarkPendingPersistRef.current) {
          persistReadWatermarksNow();
        }
        pqMetaRef.current = committedMeta;
        myBundleRef.current = nextBundle;
        prekeyLastRotatedAtRef.current = now;
        setPrekeyLastRotatedAt(now);
        setPrekeyMetaVersion((v) => v + 1);
        await tauri
          .settingsSet(PREKEY_LAST_ROTATED_SETTING, String(now), committedEpoch || undefined, activeWriteTokenRef.current ?? undefined)
          .catch(() => {});
        broadcastWorkspaceEvent("identity-changed", committedEpoch);
      } catch (err) {
        if (sessionEpochRef.current === startEpoch) {
          bundlePgpSigRef.current = prevSig;
        }
        throw err;
      } finally {
        if (!pqCommitted) {
          await pqSession.discardLocalPqHandle(stagedRot.stagedHandle).catch(() => {});
        }
        await pqSession.discardPendingPqKey(stagedRot.pqKeysRef).catch(() => {});
      }
      if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return;
      const relaySubmit = relayClientRef.current?.publishBundleWithStatus() ?? { status: "offline" as const };
      if (relaySubmit.status === "sent" && relaySubmit.generation && relaySubmit.hash) {
        relayPendingBundleSyncRef.current = { generation: relaySubmit.generation, hash: relaySubmit.hash };
      } else if (relaySubmit.status !== "sent") {
        relayPendingBundleSyncRef.current = null;
      }
      const res = await endpointManagerRef.current?.pushBundleToAll();
      if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return;
      const syncParts: string[] = [];
      if (relaySubmit.status === "sent") {
        syncParts.push("正在向私人中继同步新密钥束（等待服务端确认）");
      } else if (relaySubmit.status === "up_to_date") {
        syncParts.push("私人中继已是最新密钥束");
      } else if (relaySubmit.status === "stale") {
        syncParts.push("私人中继已保存更高代次密钥束，未执行降级覆盖，请导入最新加密身份备份");
      } else if (relaySubmit.status === "unsupported") {
        syncParts.push("当前私人中继不支持在线密钥束刷新（请升级服务端或重新注册）");
      }
      if (res && res.total > 0) syncParts.push(`已向 ${res.pushed}/${res.total} 个在线房间同步新密钥束`);
      const syncNote =
        syncParts.length > 0 ? `；${syncParts.join("，")}` : "；将在下次连接房间或发消息时自动同步";
      if (!opts?.silent) {
        toast(
          `封装钥已滚动（代次 #${stagedRot.meta.gen ?? 1}），旧钥保留 ${graceDays} 天宽限期${syncNote}`,
          relaySubmit.status === "sent" || relaySubmit.status === "unsupported" || relaySubmit.status === "stale"
            ? "info"
            : "success",
        );
      }
    });
  }, [broadcastWorkspaceEvent, ensureMyBundlePgpSig, fetchGateStatus, lockInternal, persistReadWatermarksNow, refreshMyBundle, toast, withIdentityLock]);

  /** 窗口级前向保密：独立安全擦除宽限期已到期的旧封装子私钥（不递增 gen、不破坏多设备同步） */
  const pruneExpiredRetiringKeys = useCallback(async (nowMs?: number, opts?: { auto?: boolean }): Promise<boolean> => {
    return withIdentityLock(async () => {
      const startEpoch = sessionEpochRef.current;
      const curId = identityRef.current;
      const curMeta = pqMetaRef.current;
      const snapWsEpoch = workspaceEpochRef.current;
      if (!curMeta || !curId || !unlockedRef.current || !pqSession.isPqUnlocked()) return false;
      if (
        opts?.auto &&
        (activeFileTransfersRef.current > 0 ||
          bypassDownloadsInFlightRef.current.size > 0 ||
          fileAbortersRef.current.size > 0)
      ) {
        return false;
      }
      const now = nowMs ?? Date.now();
      const earliestExp = curMeta.earliestRetiringExpiryMs || 0;
      if (earliestExp <= 0 || now <= earliestExp) return false;

      const stagedPrune = await pqSession.stagePruneRetiringKem(sessionPassRef.current, now);
      if (!stagedPrune) return false;
      let pqCommitted = false;
      try {
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return false;
        if (
          opts?.auto &&
          (activeFileTransfersRef.current > 0 ||
            bypassDownloadsInFlightRef.current.size > 0 ||
            fileAbortersRef.current.size > 0)
        ) {
          return false;
        }
        const updated: Identity = { ...curId, pqKeys: stagedPrune.pqKeysRef };
        let committedId: Identity;
        let committedEpoch = snapWsEpoch;
        if (snapWsEpoch) {
          const res = await tauri.identityUpdateGuarded(updated, snapWsEpoch);
          committedId = res.identity;
          committedEpoch = res.workspaceEpoch;
        } else {
          committedId = await tauri.identitySave(updated);
        }
        let latestGate: IdentityGateStatus;
        try {
          latestGate = await fetchGateStatus();
        } catch (gateErr) {
          lockInternal(false);
          const fallbackGate = await fetchGateStatus().catch(() => null);
          if (fallbackGate) {
            workspaceEpochRef.current = fallbackGate.workspaceEpoch;
            setGateStatus(fallbackGate);
          } else if (committedEpoch) {
            workspaceEpochRef.current = committedEpoch;
          }
          throw gateErr;
        }
        if (!latestGate.exists) {
          lockInternal(false);
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          return false;
        }
        if (
          sessionEpochRef.current !== startEpoch ||
          !unlockedRef.current ||
          (committedEpoch && latestGate.workspaceEpoch !== committedEpoch)
        ) {
          if (sessionEpochRef.current === startEpoch && unlockedRef.current) {
            lockInternal(false);
          } else {
            pgp.lockIdentity();
          }
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          broadcastWorkspaceEvent("identity-changed", latestGate.workspaceEpoch);
          return false;
        }
        const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPrune.stagedHandle);
        pqCommitted = true;
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          pgp.lockIdentity();
          return false;
        }
        workspaceEpochRef.current = committedEpoch;
        identityRef.current = committedId;
        setIdentity(committedId);
        setGateStatus(latestGate);
        pqMetaRef.current = committedMeta;
        setPrekeyMetaVersion((v) => v + 1);
        broadcastWorkspaceEvent("identity-changed", committedEpoch);
        return true;
      } finally {
        if (!pqCommitted) {
          await pqSession.discardLocalPqHandle(stagedPrune.stagedHandle).catch(() => {});
        }
        await pqSession.discardPendingPqKey(stagedPrune.pqKeysRef).catch(() => {});
      }
    });
  }, [broadcastWorkspaceEvent, fetchGateStatus, lockInternal, refreshMyBundle, withIdentityLock]);

  const selfRevoke = useCallback(
    async (reason: string) => {
      if (!identityRef.current || !pqMetaRef.current || !pqSession.isPqUnlocked()) throw new Error("PQ 密钥未就绪");
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const rev = await pqSession.signRevocationWithActive(myFpr, myFpr, reason);
      const revs = [...myRevocationsRef.current, rev];
      myRevocationsRef.current = revs;
      setMyRevocations(revs);
      await tauri.settingsSet("myRevocations", JSON.stringify(revs));
      const saved = await tauri.identitySave({ ...identityRef.current, revokedAt: Date.now() });
      identityRef.current = saved;
      setIdentity(saved);
      await refreshMyBundle(null, { id: saved, revocations: revs });

      // 断连前先把含自吊销声明的最新 bundle 主动推送到全部在线房间节点（P1-14）
      const pub = await endpointManagerRef.current?.pushBundleToAll();
      lock();
      if (pub && pub.pushed > 0) {
        toast(`身份已自吊销，已向 ${pub.pushed}/${pub.total} 个在线房间节点发布吊销声明`, "success");
      } else {
        toast("身份已在本地标记自吊销并锁定（当前无在线房间可实时广播，请通过其他可信渠道通知联系人）", "info");
      }
    },
    [lock, refreshMyBundle, toast],
  );

  const revokeContact = useCallback(
    async (contactId: number, reason: string) => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      if (!contact?.fingerprint) throw new Error("联系人不存在");
      const org = myOrgInfo();
      if (!org.ok || (org.role !== "root" && org.role !== "admin")) {
        throw new Error(org.reason ?? "仅组织 root 或 admin 角色有权吊销下级成员");
      }
      const targetSec = contactSecurity(contactId);
      if (!targetSec.chain?.ok || targetSec.chain.org !== org.org) {
        throw new Error("只能吊销同一组织内的有效成员");
      }
      if (org.role === "admin" && targetSec.chain.role !== "member") {
        throw new Error("admin 仅能吊销 member 成员，不能吊销同级或上级");
      }
      if (!pqMetaRef.current || !identityRef.current || !pqSession.isPqUnlocked()) throw new Error("PQ 密钥未就绪");
      const rev = await pqSession.signRevocationWithActive(
        normalizeFpr(identityRef.current.fingerprint),
        normalizeFpr(contact.fingerprint),
        reason,
      );
      const revs = [...myRevocationsRef.current, rev];
      myRevocationsRef.current = revs;
      setMyRevocations(revs);
      await tauri.settingsSet("myRevocations", JSON.stringify(revs));
      await refreshMyBundle(null, { revocations: revs });
      await endpointManagerRef.current?.pushBundleToAll();
      toast(`已吊销「${contact.name}」并写入吊销声明`, "success");
    },
    [contactSecurity, myOrgInfo, refreshMyBundle, toast],
  );

  const createOrg = useCallback(
    async (name: string) => {
      if (!identityRef.current || !pqMetaRef.current || !pqSession.isPqUnlocked()) throw new Error("PQ 密钥未就绪");
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const cert = await pqSession.signCertWithActive({
        issuerFpr: myFpr,
        org: name.trim(),
        subject: myFpr,
        subjectPq: pqMetaRef.current.pqAnchor,
        role: "root",
        days: 3650,
      });
      const certs = [...myCertsRef.current, cert];
      myCertsRef.current = certs;
      setMyCerts(certs);
      await tauri.settingsSet("myCerts", JSON.stringify(certs));
      await refreshMyBundle(null, { certs });
      toast(`组织「${name.trim()}」已建立，你是 root`, "success");
    },
    [refreshMyBundle, toast],
  );

  const issueCertTo = useCallback(
    async (contactId: number, role: "admin" | "member") => {
      const contact = contactsRef.current.find((c) => c.id === contactId);
      if (!contact?.fingerprint) throw new Error("联系人不存在");
      const bundle = parseContactBundle(contact);
      if (!bundle) throw new Error("该联系人还没有 v2 密钥束");
      const org = myOrgInfo();
      if (!org.ok || (org.role !== "root" && org.role !== "admin")) {
        throw new Error(org.reason ?? "仅 root 或 admin 可签发下级证书");
      }
      if (org.role === "admin" && role !== "member") {
        throw new Error("admin 只能签发 member 角色证书");
      }
      if (!pqMetaRef.current || !identityRef.current || !pqSession.isPqUnlocked()) throw new Error("PQ 密钥未就绪");
      const cert = await pqSession.signCertWithActive({
        issuerFpr: normalizeFpr(identityRef.current.fingerprint),
        org: org.org!,
        subject: normalizeFpr(contact.fingerprint),
        subjectPq: pqIdentityAnchor(bundle),
        role,
        days: 365,
      });
      const certs = [...myCertsRef.current, cert];
      myCertsRef.current = certs;
      setMyCerts(certs);
      await tauri.settingsSet("myCerts", JSON.stringify(certs));
      await refreshMyBundle(null, { certs });
      toast(`已为「${contact.name}」签发 ${role} 证书（随下一条消息送达）`, "success");
    },
    [myOrgInfo, refreshMyBundle, toast],
  );

  // ---------- 完整加密身份备份导入/导出（P1-12） ----------

  const exportFullBackup = useCallback(async (backupPassphrase: string): Promise<string> => {
    const curId = identityRef.current;
    if (!curId || !pqMetaRef.current || !pqSession.isPqUnlocked()) throw new Error("请先解锁身份后再导出完整备份");
    if (!backupPassphrase || backupPassphrase.length < 6) {
      throw new Error("请为完整身份备份设置至少 6 位加密口令");
    }
    // P0-05 & A02 & Phase 4: 导出时分别在 Rust 原生层以备份口令 B 重新加密内层 PGP 私钥与 PQ 密钥环，
    // 绝不将明文 PGP 私钥或明文 PQ 私钥字段（edSk/mldsaSk/xSk）回传至 WebView JS
    const reEncryptedPrivateKey = await pgp.exportProtectedPrivateKey(
      curId.privateKey,
      curId.hasPassphrase ? sessionPassRef.current : "",
      backupPassphrase,
    );
    const reEncryptedPqKeyring = await pqSession.exportProtectedKeyring(backupPassphrase);

    const payload = {
      v: 2,
      kind: "pigeon-full-backup-payload",
      innerPgpMatchesBackupPass: true,
      identity: {
        name: curId.name,
        email: curId.email,
        publicKey: curId.publicKey,
        privateKey: reEncryptedPrivateKey,
        fingerprint: curId.fingerprint,
        curve: curId.curve,
        hasPassphrase: true,
        revokedAt: curId.revokedAt ?? null,
        createdAt: curId.createdAt,
      },
      keyringEnc: reEncryptedPqKeyring,
      certs: myCertsRef.current,
      revocations: myRevocationsRef.current,
      exportedAt: Date.now(),
    };
    const salt = randomSeed(16);
    const nonce = randomSeed(24);
    const mKiB = DEFAULT_ARGON2_M_KIB;
    const t = DEFAULT_ARGON2_T;
    const p = DEFAULT_ARGON2_P;
    const key = deriveArgon2idBytes(backupPassphrase, salt, mKiB, t, p);
    const plainPayload = new TextEncoder().encode(JSON.stringify(payload));
    let ct: Uint8Array;
    try {
      ct = aeadEncrypt(key, nonce, plainPayload);
    } finally {
      key.fill(0);
      plainPayload.fill(0);
    }
    return JSON.stringify(
      {
        v: 2,
        kind: "pigeon-full-backup",
        kdf: ARGON2ID_ALG,
        enc: "ARGON2ID/XChaCha20-Poly1305",
        mKiB,
        t,
        p,
        salt: b64(salt),
        nonce: b64(nonce),
        ct: b64(ct),
      },
      null,
      2,
    );
  }, []);

  // ---------- 私人中继连接（Cloudflare Workers / 经典 Rust pigeon-relay） ----------

  const connectRelay = useCallback(
    (
      urlInput: string,
      secretArg?: string,
      opts?: { hidden?: boolean; inviterFpr?: string; expectedBundleHash?: string },
    ) => {
      if (demoMode) {
        toast("演示模式已隔离真实网络，请关闭 ?demo=1 后创建独立身份", "error");
        return;
      }
      if (!identityRef.current) {
        toast("请先创建或导入身份", "error");
        return;
      }
      if (!pgp.isUnlocked()) {
        toast("请先解锁私钥，才能连接服务器", "error");
        return;
      }

      // 先严格校验 URL（WRELAY-P1-03）：非法地址绝不切断现有连接、改写内存状态或落盘脏数据
      let url: string;
      try {
        url = normalizeRelayUrl(urlInput, { allowInsecure: allowInsecureRoomUrls });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        setRelayError(errMsg);
        toast(errMsg, "error");
        return;
      }

      const prevRelayClient = relayClientRef.current;
      prevRelayClient?.disconnect();
      if (prevRelayClient) {
        for (const item of outboundRelayAbortersRef.current.values()) {
          if (item.client === prevRelayClient) {
            item.markRelaySwitched();
            item.abortCtrl.abort();
          }
        }
        clearBypassDownloadScheduler(prevRelayClient);
      }
      contactBundleRefreshedAtRef.current.clear();
      inFlightPreSendBundleRefreshRef.current.clear();
      earlyDeliveredReceiptsRef.current.clear();
      // I-6: 重连或切线时仅清理发送中的残余追踪器，保留已落定 queued 附件追踪器（由 onDelivered 按来源中继地址匹配）
      clearPendingAttachmentDelivery(undefined, { onlySending: true });
      setRelayQueueStats(null);
      setRelayQueueStatsUpdatedAt(null);
      clearPendingRelayMessages();

      const configSeq = ++relayConfigSeqRef.current;
      const nextConnGen = ++relayConnGenRef.current;
      setRelayConnGen(nextConnGen);
      relayVisibilitySeqRef.current += 1;
      const effectiveSecret =
        secretArg !== undefined
          ? secretArg.trim()
          : url === relayUrlRef.current
            ? relaySecretRef.current
            : "";
      const effectiveHidden =
        typeof opts?.hidden === "boolean"
          ? opts.hidden
          : (relayVisibilityMapRef.current.get(url) ?? false);
      if (typeof opts?.hidden === "boolean") {
        const nextVisMap = new Map(relayVisibilityMapRef.current);
        nextVisMap.set(url, opts.hidden);
        relayVisibilityMapRef.current = nextVisMap;
        setRelayVisibilityMap(visibilityMapToRecord(nextVisMap));
        relayExplicitDiscoverableRef.current = { url, discoverable: !opts.hidden };
      } else {
        relayExplicitDiscoverableRef.current = null;
      }
      const connectEpoch = sessionEpochRef.current;
      const connectWriteToken = activeWriteTokenRef.current;
      const isBoundClientCurrent = () =>
        relayClientRef.current === client &&
        sessionEpochRef.current === connectEpoch &&
        activeWriteTokenRef.current === connectWriteToken &&
        unlockedRef.current;
      clearPendingRelayMessages();
      clearSyncRuntimeBuffers();
      relayDeviceSyncEnabledRef.current = false;
      relayDeviceCountRef.current = 0;
      setRelayDeviceSyncEnabled(false);
      setRelayDeviceCount(0);
      setRelayDevices([]);
      setRelayStaleBundleInfoSynced(null);
      staleBundleNotifiedRef.current = null;
      const cleanInvFpr = opts?.inviterFpr ? normalizeFpr(opts.inviterFpr) : "";
      const cleanInvBh = opts?.expectedBundleHash?.trim().toLowerCase() ?? "";
      if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(cleanInvFpr)) {
        pendingRelayInviteRef.current = {
          url,
          inviterFpr: cleanInvFpr,
          ...(/^[0-9a-f]{64}$/.test(cleanInvBh) ? { expectedBundleHash: cleanInvBh } : {}),
        };
      } else {
        pendingRelayInviteRef.current = null;
      }
      const client = new RelayClient({
        secret: effectiveSecret,
        allowInsecure: allowInsecureRoomUrls,
        getDeviceInfo: () => {
          if (!deviceIdRef.current || !isValidDeviceId(deviceIdRef.current)) {
            const generated = generateDeviceId();
            const friendly = deviceNameRef.current || defaultDeviceName();
            deviceIdRef.current = generated;
            deviceNameRef.current = friendly;
            setDeviceId(generated);
            setDeviceName(friendly);
            void tauri.settingsSet(DEVICE_ID_SETTING, generated).catch(() => {});
            void tauri.settingsSet(DEVICE_NAME_SETTING, friendly).catch(() => {});
          }
          return {
            deviceId: deviceIdRef.current,
            deviceName: deviceNameRef.current || defaultDeviceName(),
          };
        },
        // P1-2: 隐藏偏好始终发送 discoverable:false（零暴露窗口）；显式取消隐藏仅在该次手动连接发送 true；
        // 其余自动恢复/未修改场景一律省略 discoverable，让服务端保持权威可见性，绝不静默重新公开！
        getDesiredDiscoverable: () => {
          if (relayVisibilityMapRef.current.get(url) === true) return false;
          const explicit = relayExplicitDiscoverableRef.current;
          if (explicit && explicit.url === url && explicit.discoverable === true) {
            return true;
          }
          return undefined;
        },
        handlers: {
          onStatus: (status, serverName) => {
            if (!isBoundClientCurrent()) return;
            setRelayStatus(status);
            if (serverName) setRelayServerName(serverName);
            if (status === "online") {
              setRelayError(null);
              toast(`已连接 ${serverName || url}`, "success");
              refreshPresence();
              const pendingInv = pendingRelayInviteRef.current;
              if (pendingInv && pendingInv.url === url) {
                pendingRelayInviteRef.current = null;
                const myNormFpr = identityRef.current ? normalizeFpr(identityRef.current.fingerprint) : "";
                if (pendingInv.inviterFpr && pendingInv.inviterFpr !== myNormFpr) {
                  void (async () => {
                    try {
                      const keyMaterial = await client.keyLookupOnce(pendingInv.inviterFpr);
                      if (!isBoundClientCurrent()) return;
                      if (!keyMaterial) {
                        toast("已连接中继，但暂未在中继查到邀请人公钥，可稍后按指纹添加", "info");
                        return;
                      }
                      if (pendingInv.expectedBundleHash) {
                        const inspection = inspectKeyMaterial(keyMaterial);
                        if (inspection.kind !== "bundle-v2") {
                          toast("警告：中继返回的邀请人密钥缺少抗量子密钥束，与邀请摘要不符，已拒绝自动添加", "error");
                          return;
                        }
                        const actualHash = bundleInviteIdentityHash(inspection.bundle);
                        if (!constantTimeHexEqual(actualHash, pendingInv.expectedBundleHash)) {
                          toast("警告：邀请人密钥束摘要与邀请二维码/链接不一致，可能遭到中继篡改，已拒绝自动添加", "error");
                          return;
                        }
                        await addContactFromKey(keyMaterial, undefined, {
                          expectedFpr: pendingInv.inviterFpr,
                          requirePgpSig: true,
                        });
                        if (isBoundClientCurrent()) {
                          toast("已通过邀请密钥束防篡改摘要核验并添加邀请人", "success");
                        }
                      } else {
                        const isBundle = keyMaterial.trim().startsWith("{");
                        await addContactFromKey(keyMaterial, undefined, {
                          expectedFpr: pendingInv.inviterFpr,
                          requirePgpSig: isBundle,
                        });
                        if (isBoundClientCurrent()) {
                          toast("已按邀请指纹添加邀请人，请当面或语音核对 60 位安全码", "info");
                        }
                      }
                    } catch (invErr) {
                      if (isBoundClientCurrent()) {
                        toast(
                          `核验邀请人密钥失败：${invErr instanceof Error ? invErr.message : String(invErr)}`,
                          "error",
                        );
                      }
                    }
                  })();
                }
              }
              if (client.pushWakeupEnabled) {
                if (pushWebhookUrlRef.current) {
                  if (!serverPushEnabledRef.current && pushWebhookSyncedRelayUrlRef.current === url) {
                    // 服务端已因 404/410 自动清理该中继曾确认同步过的失效推送端点：停止死循环重传并提示用户重新配置
                    pushWebhookUrlRef.current = "";
                    pushWebhookSyncedRelayUrlRef.current = "";
                    setPushWebhookUrl("");
                    setPushWakeupEnabledOnServer(false);
                    void tauri
                      .settingsSet(
                        PUSH_WEBHOOK_SETTING,
                        "",
                        workspaceEpochRef.current || undefined,
                        connectWriteToken ?? undefined,
                      )
                      .catch(() => {});
                    toast("离线唤醒推送端点已失效并由中继自动停用，请在设置中重新配置推送地址", "info");
                  } else if (pushWebhookSyncedRelayUrlRef.current !== url) {
                    // 涵盖离线改地址/切协议、切换中继或无 syncedRelayUrl 的旧记录：无论服务端 push_enabled 为 true 或 false 均同步最新配置
                    const urlToSync = pushWebhookUrlRef.current;
                    const kindToSync = pushWebhookKindRef.current;
                    void client
                      .setPushWebhook(urlToSync, kindToSync)
                      .then(async (res) => {
                        if (!isBoundClientCurrent() || !res.ok || !res.enabled) return;
                        if (pushWebhookUrlRef.current !== urlToSync || pushWebhookKindRef.current !== kindToSync) return;
                        pushWebhookSyncedRelayUrlRef.current = url;
                        serverPushEnabledRef.current = true;
                        setPushWakeupEnabledOnServer(true);
                        const encSynced = await pqSession
                          .encryptLocalStringWithSession(
                            null,
                            JSON.stringify({ url: urlToSync, kind: kindToSync, syncedRelayUrl: url }),
                            "push-webhook",
                          )
                          .catch(() => null);
                        if (encSynced && isBoundClientCurrent()) {
                          await tauri
                            .settingsSet(
                              PUSH_WEBHOOK_SETTING,
                              encSynced,
                              workspaceEpochRef.current || undefined,
                              connectWriteToken ?? undefined,
                            )
                            .catch(() => {});
                        }
                      })
                      .catch(() => {});
                  }
                } else if (serverPushEnabledRef.current) {
                  // 若本机离线清除了推送配置而服务端仍残留旧配置，重连后立即同步清除
                  void client.setPushWebhook(null).catch(() => {});
                }
              }
              if (presenceTimerRef.current) clearInterval(presenceTimerRef.current);
              presenceTimerRef.current = setInterval(() => refreshPresence(), 30_000);
            } else {
              clearPendingRelayMessages();
              clearSyncRuntimeBuffers();
              relayDeviceSyncEnabledRef.current = false;
              relayDeviceCountRef.current = 0;
              setRelayDeviceSyncEnabled(false);
              setRelayDeviceCount(0);
              setRelayDevices([]);
              setRelayStaleBundleInfoSynced(null);
              serverPushEnabledRef.current = false;
              setPushWakeupSupported(false);
              setPushWakeupEnabledOnServer(false);
              setRelayBlobBypass({ enabled: false, maxBytes: 0 });
              setRelayQueueStats(null);
              if (presenceTimerRef.current) {
                clearInterval(presenceTimerRef.current);
                presenceTimerRef.current = null;
              }
            }
          },
          onVisibilityState: (discoverable, directoryEnabled) => {
            if (!isBoundClientCurrent()) return;
            if (typeof discoverable === "boolean") {
              const serverHidden = !discoverable;
              setRelayServerHidden(serverHidden);
              // P1-04: 以服务端权威 discoverable 刷新本机显示与按 URL 缓存（保留其他设备已设定的隐藏偏好）
              relayHiddenRef.current = serverHidden;
              setRelayHiddenState(serverHidden);
              const curMapVal = relayVisibilityMapRef.current.get(url);
              if (curMapVal !== serverHidden) {
                const nextVisMap = new Map(relayVisibilityMapRef.current);
                nextVisMap.set(url, serverHidden);
                relayVisibilityMapRef.current = nextVisMap;
                setRelayVisibilityMap(visibilityMapToRecord(nextVisMap));
              }
              const explicit = relayExplicitDiscoverableRef.current;
              if (explicit && explicit.url === url && explicit.discoverable === discoverable) {
                relayExplicitDiscoverableRef.current = null;
              }
            }
            if (typeof directoryEnabled === "boolean") {
              setRelayDirectoryEnabled(directoryEnabled);
            }
          },
          onStaleBundleDetected: (localGen, serverGen) => {
            if (!isBoundClientCurrent()) return;
            setRelayStaleBundleInfoSynced({ localGen, serverGen });
            const key = `${client.getConnectionGen()}:${localGen}:${serverGen}`;
            if (staleBundleNotifiedRef.current !== key) {
              staleBundleNotifiedRef.current = key;
              toast(
                `私人中继已保存更高代次的抗量子密钥束（代次 #${serverGen} > 本机 #${localGen}），已保留中继最新密钥束。请从已轮换密钥的设备导出最新完整加密身份备份并在本机导入。`,
                "info",
              );
            }
          },
          onDeviceSyncState: ({ enabled, deviceId: ackDevId, deviceCount }) => {
            if (!isBoundClientCurrent()) return;
            relayDeviceSyncEnabledRef.current = enabled;
            relayDeviceCountRef.current = deviceCount;
            setRelayDeviceSyncEnabled(enabled);
            setRelayDeviceCount(deviceCount);
            if (ackDevId && !deviceIdRef.current && isValidDeviceId(ackDevId)) {
              deviceIdRef.current = ackDevId;
              setDeviceId(ackDevId);
            }
          },
          onDevicesChanged: (count) => {
            if (!isBoundClientCurrent()) return;
            relayDeviceCountRef.current = count;
            setRelayDeviceCount(count);
          },
          onPushWakeupState: ({ supported, enabled }) => {
            if (!isBoundClientCurrent()) return;
            serverPushEnabledRef.current = enabled;
            setPushWakeupSupported(supported);
            setPushWakeupEnabledOnServer(enabled);
          },
          onBlobBypassState: (info) => {
            if (!isBoundClientCurrent()) return;
            setRelayBlobBypass(info);
          },
          onQueueStats: (stats) => {
            if (!isBoundClientCurrent()) return;
            setRelayQueueStats(stats);
            setRelayQueueStatsUpdatedAt(Date.now());
          },
          onSyncAck: (msgId, delivered, queued) => {
            if (!isBoundClientCurrent() || !msgId) return;
            const pending = pendingHistorySyncSendsRef.current.get(msgId);
            if (pending && pending.client === client && pending.connGen === client.getConnectionGen()) {
              clearTimeout(pending.timer);
              pendingHistorySyncSendsRef.current.delete(msgId);
              pending.resolve({ delivered, queued });
            }
          },
          onSyncMessage: (fromDeviceId, msgId, blocks, queueId) => {
            if (!isBoundClientCurrent()) return;
            // P2-05: 顶层挂载拒绝兜底，杜绝任何异常演变为 unhandled rejection
            void handleSelfSyncMessage(fromDeviceId, msgId, blocks, queueId, {
              client,
              connGen: client.getConnectionGen(),
              startEpoch: connectEpoch,
              writeToken: connectWriteToken,
            }).catch(() => {});
          },
          onMessage: (from, groupId, msgId, blocks, queueId, queuedAt) => {
            void handleNetworkMessage(from, groupId, msgId, blocks, queueId, {
              client,
              connGen: client.getConnectionGen(),
              startEpoch: connectEpoch,
              writeToken: connectWriteToken,
              queuedAt,
            });
          },
          onGroupState: (g) => {
            if (!isBoundClientCurrent()) return;
            void handleGroupState(g, {
              client,
              connGen: client.getConnectionGen(),
              startEpoch: connectEpoch,
              writeToken: connectWriteToken,
            });
          },
          onPresence: (online) => {
            if (!isBoundClientCurrent()) return;
            setOnlineFprs(online);
          },
          onSentAck: (msgId, _to, queued) => {
            if (!isBoundClientCurrent()) return;
            settlePendingAck(msgId, queued ? "queued" : "sent");
            const mirror = pendingSyncOutMirrorsRef.current.get(msgId);
            if (mirror) {
              pendingSyncOutMirrorsRef.current.delete(msgId);
              const syncMsg: SyncOutMsgPayload = {
                v: 1,
                kind: "pigeon-sync-out-msg",
                originDeviceId: deviceIdRef.current,
                targetType: mirror.targetType,
                ...(mirror.peerFpr ? { peerFpr: mirror.peerFpr } : {}),
                ...(mirror.groupId ? { groupId: mirror.groupId } : {}),
                msgId: mirror.msgId,
                text: mirror.text,
                createdAt: mirror.createdAt,
                status: queued ? "queued" : "sent",
              };
              void emitSelfSyncPayload(syncMsg);
            }
          },
          onDelivered: (msgId, to) => {
            if (!isBoundClientCurrent()) return;
            // M-1a & I-6: 优先检查发送中及已落定/跨锁屏恢复的 queued 附件子包（manifest + chunks）统一映射；
            // 发送中拦截 manifest delivered 绝不提前置 sent，仅当发送结束、来源中继匹配且全部已排队子包均确认送达后单调升级父气泡为 sent 并持久化更新！
            const mappedParentSid = attachmentPacketToParentRef.current.get(msgId);
            if (mappedParentSid) {
              const parent = pendingAttachmentDeliveryRef.current.get(mappedParentSid);
              if (parent) {
                const boundRelayNorm = normalizeRelayUrl(url, { allowInsecure: true });
                if (parent.relayUrl && boundRelayNorm && parent.relayUrl !== boundRelayNorm) {
                  return;
                }
                if (parent.completedAwaitingSentCommit) {
                  attachmentPacketToParentRef.current.delete(msgId);
                  return;
                }
                parent.deliveredMsgIds.add(msgId);
                const removedQueued = parent.remainingQueuedMsgIds.delete(msgId);
                if (removedQueued) {
                  parent.receiptVersion += 1;
                }
                const enqueueFallbackReceiptWrite = (
                  sid: string,
                  targetKey: string,
                  msgRecordId: number,
                  guard: { startEpoch: number; wsEpoch: string; writeToken: number | null },
                  expectedParentRef: PendingAttachmentDeliveryRecord,
                  forceEmpty?: boolean,
                ) => {
                  const prevChain = pendingAttachmentFallbackWriteChainRef.current.get(sid) ?? Promise.resolve();
                  const nextChain = prevChain
                    .catch(() => {})
                    .then(async () => {
                      const isAlive = () =>
                        sessionEpochRef.current === guard.startEpoch &&
                        activeWriteTokenRef.current === guard.writeToken &&
                        unlockedRef.current;
                      if (!isAlive()) return;
                      const liveParent = pendingAttachmentDeliveryRef.current.get(sid);
                      // Round-7 Minor 4 遗留修复：非强制部分回执兜底必须确认同一追踪器仍在位、未完成且剩余集合非空；
                      // 若期间因容量满额被淘汰或已替换，严禁将缺失的 liveParent 误编为空数组 [] 导致重载误报 sent！
                      if (!forceEmpty) {
                        if (
                          !liveParent ||
                          liveParent !== expectedParentRef ||
                          liveParent.completedAwaitingSentCommit
                        ) {
                          return;
                        }
                        if (liveParent.persistedReceiptVersion >= liveParent.receiptVersion) {
                          return;
                        }
                      }
                      const snapVer = liveParent && liveParent === expectedParentRef ? liveParent.receiptVersion : 0;
                      const curParentMsg = (messagesRef.current[targetKey] ?? []).find((x) => x.id === msgRecordId);
                      if (
                        !curParentMsg ||
                        curParentMsg.direction !== "out" ||
                        (curParentMsg.status !== "queued" && curParentMsg.status !== "sending")
                      ) {
                        return;
                      }
                      const remainingSnapshot = forceEmpty ? [] : [...liveParent!.remainingQueuedMsgIds];
                      if (!forceEmpty && remainingSnapshot.length === 0) {
                        return;
                      }
                      const parsedAtt = parseAttachmentMessage(curParentMsg.body);
                      if (!parsedAtt) return;
                      const fallbackBody = encodeAttachmentMessage({
                        ...parsedAtt,
                        pendingReceiptIds: remainingSnapshot,
                      });
                      try {
                        const encFallback = await encryptMessageBody(fallbackBody);
                        if (!isAlive()) return;
                        if (!forceEmpty) {
                          const liveBeforeWrite = pendingAttachmentDeliveryRef.current.get(sid);
                          if (
                            !liveBeforeWrite ||
                            liveBeforeWrite !== expectedParentRef ||
                            liveBeforeWrite.completedAwaitingSentCommit
                          ) {
                            return;
                          }
                        }
                        const curMsgAfterEnc = (messagesRef.current[targetKey] ?? []).find((x) => x.id === msgRecordId);
                        if (
                          !curMsgAfterEnc ||
                          (curMsgAfterEnc.status !== "queued" && curMsgAfterEnc.status !== "sending")
                        ) {
                          return;
                        }
                        await withSameSessionEpochRetry(guard.startEpoch, guard.writeToken, guard.wsEpoch, (ep) =>
                          tauri.messageUpdateBody(msgRecordId, encFallback, ep),
                        );
                        if (!isAlive()) return;
                        const liveAfterWrite = pendingAttachmentDeliveryRef.current.get(sid);
                        if (liveAfterWrite && liveAfterWrite === expectedParentRef && snapVer > 0) {
                          liveAfterWrite.persistedReceiptVersion = Math.max(
                            liveAfterWrite.persistedReceiptVersion,
                            snapVer,
                          );
                        }
                        const curMsgAfterWrite = (messagesRef.current[targetKey] ?? []).find((x) => x.id === msgRecordId);
                        if (
                          !curMsgAfterWrite ||
                          (curMsgAfterWrite.status !== "queued" && curMsgAfterWrite.status !== "sending")
                        ) {
                          return;
                        }
                        const patchBody = (list: Message[]) =>
                          list.map((m) => (m.id === msgRecordId ? { ...m, body: fallbackBody } : m));
                        messagesRef.current = {
                          ...messagesRef.current,
                          [targetKey]: patchBody(messagesRef.current[targetKey] ?? []),
                        };
                        setMessages((prev) => ({
                          ...prev,
                          [targetKey]: patchBody(prev[targetKey] ?? []),
                        }));
                        // Round-6/7 Important B: 兜底落盘推进 persistedReceiptVersion 后，尝试释放已满足基础路由门禁的 queued 提交
                        flushDeferredQueuedAttachmentStatusesRef.current?.();
                      } catch {
                        // 仍保留后台指数退避重试
                      }
                    });
                  pendingAttachmentFallbackWriteChainRef.current.set(sid, nextChain);
                  void nextChain.finally(() => {
                    if (pendingAttachmentFallbackWriteChainRef.current.get(sid) === nextChain) {
                      pendingAttachmentFallbackWriteChainRef.current.delete(sid);
                    }
                  });
                };
                if (!parent.sending && parent.remainingQueuedMsgIds.size === 0) {
                  const delivStartEpoch = sessionEpochRef.current;
                  const delivWsEpoch = workspaceEpochRef.current;
                  const delivWriteToken = activeWriteTokenRef.current;
                  const parentTargetKey = parent.targetKey;
                  const parentMsgRecordId = parent.msgRecordId;
                  // Round-6 Important A & Minor 4: 仅解除入站回执路由并显式标记 completedAwaitingSentCommit=true，
                  // 在 SQLite 成功写入 sent 之前保留于 pendingAttachmentDeliveryRef 与全量快照中，杜绝双附件交错写入抹掉待提交项！
                  for (const pid of parent.trackedPacketMsgIds) {
                    if (attachmentPacketToParentRef.current.get(pid) === mappedParentSid) {
                      attachmentPacketToParentRef.current.delete(pid);
                    }
                  }
                  parent.trackedPacketMsgIds.clear();
                  parent.finalizing = false;
                  parent.completedAwaitingSentCommit = true;
                  parent.receiptVersion += 1;
                  pendingAttachmentDeferredQueuedRef.current.delete(mappedParentSid);
                  const curParentMsg = (messagesRef.current[parentTargetKey] ?? []).find(
                    (x) => x.id === parentMsgRecordId,
                  );
                  const guard = { startEpoch: delivStartEpoch, wsEpoch: delivWsEpoch, writeToken: delivWriteToken };
                  if (
                    curParentMsg &&
                    curParentMsg.direction === "out" &&
                    (curParentMsg.status === "queued" || curParentMsg.status === "sending")
                  ) {
                    void (async () => {
                      const sentOk = await commitAttachmentStatusDurable(
                        mappedParentSid,
                        parentTargetKey,
                        parentMsgRecordId,
                        "sent",
                        guard,
                      );
                      if (sentOk) {
                        void clearPendingAttachmentDelivery(mappedParentSid, {
                          persist: true,
                          ...guard,
                        });
                      } else {
                        // 双重兜底：保留 completedAwaitingSentCommit 主快照 + 写入父消息正文 pendingReceiptIds: []
                        void persistPendingAttachmentDeliveries(guard);
                        enqueueFallbackReceiptWrite(
                          mappedParentSid,
                          parentTargetKey,
                          parentMsgRecordId,
                          guard,
                          parent,
                          true,
                        );
                      }
                    })();
                  } else {
                    void clearPendingAttachmentDelivery(mappedParentSid, {
                      persist: true,
                      ...guard,
                    });
                  }
                } else if (!parent.sending && removedQueued) {
                  const delivStartEpoch = sessionEpochRef.current;
                  const delivWsEpoch = workspaceEpochRef.current;
                  const delivWriteToken = activeWriteTokenRef.current;
                  const parentTargetKey = parent.targetKey;
                  const parentMsgRecordId = parent.msgRecordId;
                  const guard = { startEpoch: delivStartEpoch, wsEpoch: delivWsEpoch, writeToken: delivWriteToken };
                  void (async () => {
                    const persistedOk = await persistPendingAttachmentDeliveries(guard);
                    if (persistedOk) return;
                    // I-6 Important 3 & Round-6/7 Important B: 主追踪设置落盘失败时，按 storageId 串行向父消息正文写入加密兜底剩余 ID（pendingReceiptIds），
                    // 仅当同一追踪器仍在位且剩余非空时才写入，绝不因淘汰写出空集合 []
                    enqueueFallbackReceiptWrite(
                      mappedParentSid,
                      parentTargetKey,
                      parentMsgRecordId,
                      guard,
                      parent,
                      false,
                    );
                  })();
                }
                return;
              }
              attachmentPacketToParentRef.current.delete(msgId);
            }
            const trimmedTo = to.trim().toLowerCase();
            if (!trimmedTo) return;
            let targetKey: string | null = null;
            if (trimmedTo.startsWith("g_")) {
              const g = groupsRef.current.find((x) => x.id.toLowerCase() === trimmedTo);
              targetKey = g ? g.id : null;
            } else {
              const normTo = normalizeFpr(trimmedTo);
              const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === normTo);
              targetKey = c ? String(c.id) : null;
            }
            const rememberEarlyDelivered = () => {
              if (earlyDeliveredReceiptsRef.current.size >= 500) {
                const oldestKey = earlyDeliveredReceiptsRef.current.keys().next().value;
                if (oldestKey !== undefined) earlyDeliveredReceiptsRef.current.delete(oldestKey);
              }
              earlyDeliveredReceiptsRef.current.set(msgId, Date.now());
            };
            if (!targetKey) {
              rememberEarlyDelivered();
              return;
            }
            const list = messagesRef.current[targetKey] ?? [];
            let matchedQueued = false;
            let matchedSendingOrMissing = true;
            for (const msg of list) {
              if (msg.direction === "out" && msg.msgId === msgId) {
                if (msg.status === "queued") {
                  // I-6: 无论单片直投（清单+片0共2包）、多片分片或 PGB1 旁路，凡缺少持久化追踪记录的附件一律禁止凭单条 manifest delivered 推断已送达
                  if (parseAttachmentMessage(msg.body)) {
                    matchedSendingOrMissing = false;
                    continue;
                  }
                  matchedQueued = true;
                  matchedSendingOrMissing = false;
                  earlyDeliveredReceiptsRef.current.delete(msgId);
                  setMessageStatusLocal(targetKey, msg.id, "sent");
                } else if (msg.status === "sent" || msg.status === "read") {
                  matchedSendingOrMissing = false;
                }
              }
            }
            // M-1: 单清单附件等在 sending 阶段（尚未合并最终状态）提前收到 delivered 时暂存，待最终状态落定时单调合并为 sent
            if (!matchedQueued && matchedSendingOrMissing) {
              rememberEarlyDelivered();
            }
          },
          onError: (code, message, fatal, ctx) => {
            if (!isBoundClientCurrent()) return;
            if (code === "bad_token") return;
            let suppressFileBackpressureToast = false;
            if (ctx?.op === "send" && ctx.msgId) {
              const isActiveFileWaiter = packetAckWaitersRef.current.has(ctx.msgId);
              if (isActiveFileWaiter && (code === "queue_full" || code === "rate_limited")) {
                suppressFileBackpressureToast = true;
              }
              pendingSyncOutMirrorsRef.current.delete(ctx.msgId);
              settlePendingAck(ctx.msgId, "failed", { code, message });
            }
            if (ctx?.op === "sync_send") {
              const friendlySyncErr =
                code === "unknown_device"
                  ? "目标设备已离线或已被移除，历史同步已中止"
                  : code === "queue_full"
                    ? "目标设备离线队列已满，历史同步已中止"
                    : code === "bad_blocks"
                      ? "历史同步数据块校验失败"
                      : code === "device_required"
                        ? "当前连接未绑定设备 ID，无法执行历史同步"
                        : message || code;
              const failResponderSession = (sessionId: string) => {
                const inc = incomingHistoryRuntimeRef.current;
                if (!inc || inc.sessionId !== sessionId) return;
                inc.cancelled = true;
                if (inc.expiryTimer) {
                  clearTimeout(inc.expiryTimer);
                  inc.expiryTimer = null;
                }
                clearPendingHistorySyncSends({ sessionId: inc.sessionId, role: "responder" }, friendlySyncErr);
                for (const w of inc.ackWaiters.values()) {
                  clearTimeout(w.timer);
                  w.reject(new Error(friendlySyncErr));
                }
                inc.ackWaiters.clear();
                incomingHistoryRuntimeRef.current = null;
                setIncomingHistorySync((prev) =>
                  prev && prev.sessionId === inc.sessionId
                    ? { ...prev, phase: "error", error: friendlySyncErr }
                    : prev,
                );
              };
              const failRequesterSession = (sessionId: string) => {
                const out = outgoingHistoryRuntimeRef.current;
                if (!out || out.sessionId !== sessionId) return;
                out.cancelled = true;
                if (out.expiryTimer) {
                  clearTimeout(out.expiryTimer);
                  out.expiryTimer = null;
                }
                clearPendingHistorySyncSends({ sessionId: out.sessionId, role: "requester" }, friendlySyncErr);
                outgoingHistoryRuntimeRef.current = null;
                setOutgoingHistorySync((prev) =>
                  prev && prev.sessionId === out.sessionId
                    ? { ...prev, phase: "error", error: friendlySyncErr }
                    : prev,
                );
              };
              // P1-16: 优先按 ctx.msgId 精确匹配在途历史帧（即使无 targetDeviceId 如 bad_blocks 也能精准定位，
              // 且无关旧 msgId 绝不误杀当前活跃会话！）
              if (ctx.msgId) {
                const tracked = pendingHistorySyncSendsRef.current.get(ctx.msgId);
                if (tracked && tracked.client === client && tracked.connGen === client.getConnectionGen()) {
                  clearTimeout(tracked.timer);
                  pendingHistorySyncSendsRef.current.delete(ctx.msgId);
                  tracked.reject(new Error(friendlySyncErr));
                  if (tracked.role === "responder") {
                    failResponderSession(tracked.sessionId);
                  } else {
                    failRequesterSession(tracked.sessionId);
                  }
                }
              } else if (ctx.targetDeviceId) {
                const inc = incomingHistoryRuntimeRef.current;
                if (inc && inc.requesterDeviceId === ctx.targetDeviceId && inc.connGen === client.getConnectionGen()) {
                  failResponderSession(inc.sessionId);
                }
                const out = outgoingHistoryRuntimeRef.current;
                if (out && out.targetDeviceId === ctx.targetDeviceId && out.connGen === client.getConnectionGen()) {
                  failRequesterSession(out.sessionId);
                }
              }
            }
            const isTargetError =
              code === "target_unknown_account" ||
              code === "target_not_allowed" ||
              (code === "unknown_account" &&
                (client.status === "online" || Boolean(ctx?.op && ctx.op !== "auth")));
            if (code === "unknown_account" && !isTargetError) return;
            const text = message || code;
            const opLabel =
              ctx?.op === "group_create"
                ? "（建群失败）"
                : ctx?.op === "group_add"
                  ? "（拉人失败）"
                  : ctx?.op === "send"
                    ? "（发送失败）"
                    : "";
            if (suppressFileBackpressureToast) return;
            if (fatal) {
              setRelayError(text);
              toast(`私人中继：${text}`, "error");
            } else {
              toast(`服务器${opLabel}：${text}`, code === "locked" || isTargetError ? "error" : "info");
            }
          },
          onKey: (fpr, publicKey, bundle, handledByWaiter) => {
            if (!isBoundClientCurrent()) return;
            void handleKeyLookupResult(
              fpr,
              publicKey,
              bundle,
              {
                client,
                connGen: client.getConnectionGen(),
                startEpoch: connectEpoch,
                writeToken: connectWriteToken,
              },
              Boolean(handledByWaiter),
            );
          },
          onBundlePublishResult: (result) => {
            if (!isBoundClientCurrent()) return;
            const pending = relayPendingBundleSyncRef.current;
            if (result.status === "confirmed") {
              setRelayStaleBundleInfoSynced(null);
              if (pending && pending.generation === result.generation && pending.hash === result.hash) {
                relayPendingBundleSyncRef.current = null;
                toast(`私人中继已确认同步新密钥束（代次 #${result.generation}）`, "success");
              }
            } else if (result.status === "unsupported") {
              relayPendingBundleSyncRef.current = null;
              toast("当前私人中继不支持 update_bundle，新密钥束尚未同步到中继，请升级服务端", "error");
            } else {
              relayPendingBundleSyncRef.current = null;
              toast(`私人中继同步新密钥束失败：${result.message}，请稍后重试`, "error");
            }
          },
        },
        identity: {
          getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
          getBundle: () => {
            try {
              return JSON.stringify(buildMyBundle());
            } catch {
              return null;
            }
          },
          getFingerprint: () => identityRef.current?.fingerprint ?? null,
          canSign: () => pgp.isUnlocked(),
        },
        getToken: () => {
          const fpr = identityRef.current?.fingerprint;
          if (!fpr) return null;
          return sessionTokensRef.current.get(tokenKey(url, fpr)) ?? null;
        },
        setToken: (t) => {
          const fpr = identityRef.current?.fingerprint;
          if (!fpr) return;
          const k = tokenKey(url, fpr);
          if (t) sessionTokensRef.current.set(k, t);
          else sessionTokensRef.current.delete(k);
          void persistSessionTokens(null, { startEpoch: connectEpoch, writeToken: connectWriteToken });
        },
        getPublishedBundleState: () => {
          const fpr = identityRef.current?.fingerprint;
          if (!fpr) return null;
          return relayPublishedBundlesRef.current.get(tokenKey(url, normalizeFpr(fpr))) ?? null;
        },
        setPublishedBundleState: (st) => {
          const fpr = identityRef.current?.fingerprint;
          if (!fpr) return;
          const k = tokenKey(url, normalizeFpr(fpr));
          if (st) relayPublishedBundlesRef.current.set(k, st);
          else relayPublishedBundlesRef.current.delete(k);
        },
      });
      relayClientRef.current = client;
      relayUrlRef.current = url;
      relaySecretRef.current = effectiveSecret;
      relayHiddenRef.current = effectiveHidden;
      setRelayUrl(url);
      setRelaySecret(effectiveSecret);
      setRelayHiddenState(effectiveHidden);
      setRelayServerHidden(null);
      setRelayDirectoryEnabled(null);
      setRelayVisibilityBusy(false);
      setRelayError(null);
      setRelayStatus("connecting");
      // 串行化全部中继配置与可见性持久化：在链内重新读取最新 hidden/visMap 并校验 SessionWriteGuard，杜绝乱序覆盖与拆分写入（DIR-P1-01）
      void enqueueRelaySettingsWrite(async () => {
        const guard: SessionWriteGuard = {
          startEpoch: connectEpoch,
          writeToken: connectWriteToken,
        };
        const isConfigCurrent = () =>
          relayConfigSeqRef.current === configSeq &&
          isWriteGuardActive(guard) &&
          relaySecretRef.current === effectiveSecret &&
          relayUrlRef.current === url;
        if (!isConfigCurrent()) return false;
        try {
          const latestHidden = relayHiddenRef.current;
          const latestVisMap = new Map(relayVisibilityMapRef.current);
          const payload = encodeRelaySecretRecord(url, effectiveSecret, latestHidden);
          const enc = await pqSession.encryptLocalStringWithSession(null, payload, "relay-secret");
          if (!isConfigCurrent()) return false;
          const entries: Array<{ key: string; value: string }> = [
            { key: "relaySecretEnc", value: enc },
          ];
          if (workspaceEpochRef.current) {
            entries.push({ key: "relayUrl", value: url });
            if (typeof opts?.hidden === "boolean") {
              const visEnc = await pqSession.encryptLocalStringWithSession(
                null,
                encodeRelayVisibilityMap(latestVisMap),
                "relay-visibility",
              );
              if (!isConfigCurrent()) return false;
              entries.push({ key: RELAY_VISIBILITY_SETTING, value: visEnc });
            }
          }
          return await commitSettingsEntriesAtomic(entries, isConfigCurrent);
        } catch {
          // 锁定、存储失败或加密不可用时 fail-closed，保留原有完整配置，绝不拆分写入
          return false;
        }
      });
      try {
        client.connect(url);
      } catch (err) {
        relayClientRef.current = null;
        setRelayStatus("disconnected");
        const errMsg = err instanceof Error ? err.message : String(err);
        setRelayError(errMsg);
        toast(errMsg, "error");
      }
    },
    [
      addContactFromKey,
      allowInsecureRoomUrls,
      buildMyBundle,
      clearPendingHistorySyncSends,
      clearPendingRelayMessages,
      clearSyncRuntimeBuffers,
      commitSettingsEntriesAtomic,
      demoMode,
      emitSelfSyncPayload,
      enqueueRelaySettingsWrite,
      handleGroupState,
      handleKeyLookupResult,
      handleNetworkMessage,
      handleSelfSyncMessage,
      isWriteGuardActive,
      persistSessionTokens,
      refreshPresence,
      setMessageStatusLocal,
      setRelayStaleBundleInfoSynced,
      settlePendingAck,
      toast,
    ],
  );

  const disconnectRelay = useCallback(() => {
    relayConfigSeqRef.current += 1;
    relayConnGenRef.current += 1;
    setRelayConnGen(relayConnGenRef.current);
    relayVisibilitySeqRef.current += 1;
    relayExplicitDiscoverableRef.current = null;
    const prevRelayClient = relayClientRef.current;
    prevRelayClient?.disconnect();
    relayClientRef.current = null;
    if (prevRelayClient) {
      for (const item of outboundRelayAbortersRef.current.values()) {
        if (item.client === prevRelayClient) {
          item.markRelaySwitched();
          item.abortCtrl.abort();
        }
      }
      clearBypassDownloadScheduler(prevRelayClient);
    }
    contactBundleRefreshedAtRef.current.clear();
    inFlightPreSendBundleRefreshRef.current.clear();
    earlyDeliveredReceiptsRef.current.clear();
    // I-6: 手动断开中继不得清空已持久化的 queued 附件子包追踪器，以便重新连接原中继后继续接收晚到 delivered 回执
    void clearPendingAttachmentDelivery(undefined, { onlySending: true, persist: false });
    setRelayQueueStats(null);
    setRelayQueueStatsUpdatedAt(null);
    clearPendingRelayMessages();
    clearSyncRuntimeBuffers();
    relayDeviceSyncEnabledRef.current = false;
    relayDeviceCountRef.current = 0;
    setRelayDeviceSyncEnabled(false);
    setRelayDeviceCount(0);
    setRelayDevices([]);
    setRelayStaleBundleInfoSynced(null);
    pendingRelayInviteRef.current = null;
    staleBundleNotifiedRef.current = null;
    if (presenceTimerRef.current) {
      clearInterval(presenceTimerRef.current);
      presenceTimerRef.current = null;
    }
    setRelayStatus("disconnected");
    setRelayError(null);
    setOnlineFprs([]);
    relayUrlRef.current = "";
    relaySecretRef.current = "";
    relayHiddenRef.current = false;
    relayPendingBundleSyncRef.current = null;
    setRelayHiddenState(false);
    setRelayServerHidden(null);
    setRelayDirectoryEnabled(null);
    setRelayVisibilityBusy(false);
    const clearSeq = relayConfigSeqRef.current;
    const clearEpoch = sessionEpochRef.current;
    const clearWriteToken = activeWriteTokenRef.current;
    const wsEpoch = workspaceEpochRef.current;
    void enqueueRelaySettingsWrite(async () => {
      const isClearCurrent = () =>
        relayConfigSeqRef.current === clearSeq &&
        sessionEpochRef.current === clearEpoch &&
        activeWriteTokenRef.current === clearWriteToken;
      if (!isClearCurrent()) return false;
      try {
        if (wsEpoch) {
          const entries: Array<{ key: string; value: string }> = [
            { key: "relaySecretEnc", value: "" },
            { key: "relayUrl", value: "" },
          ];
          // P1-2: 断开连接清理凭据时同步原子落盘最新的 per-URL 隐藏偏好，绝不因推进 visSeq 而丢弃已确认的隐藏设置
          const latestVisMap = new Map(relayVisibilityMapRef.current);
          if (latestVisMap.size > 0 && unlockedRef.current && pgp.isUnlocked()) {
            const visEnc = await pqSession.encryptLocalStringWithSession(
              null,
              encodeRelayVisibilityMap(latestVisMap),
              "relay-visibility",
            );
            if (!isClearCurrent()) return false;
            entries.push({ key: RELAY_VISIBILITY_SETTING, value: visEnc });
          }
          return await commitSettingsEntriesAtomic(entries, isClearCurrent);
        }
        await tauri.settingsSet("relaySecretEnc", "");
        return isClearCurrent();
      } catch {
        // 锁定或存储异常时忽略，防止破坏一致状态
        return false;
      }
    });
    setRelayUrl("");
    setRelaySecret("");
    toast("已断开服务器连接", "info");
  }, [clearPendingRelayMessages, clearSyncRuntimeBuffers, commitSettingsEntriesAtomic, enqueueRelaySettingsWrite, toast]);

  const refreshRelayDevices = useCallback(async (): Promise<RelayDeviceInfo[]> => {
    const client = relayClientRef.current;
    if (!client || client.status !== "online") return [];
    const startEpoch = sessionEpochRef.current;
    const startConnGen = client.getConnectionGen();
    const res = await client.listDevices();
    if (
      sessionEpochRef.current !== startEpoch ||
      relayClientRef.current !== client ||
      client.getConnectionGen() !== startConnGen
    ) {
      return [];
    }
    if (res.unsupported) {
      setRelayDevices([]);
      return [];
    }
    setRelayDevices(res.devices);
    relayDeviceCountRef.current = res.devices.length;
    setRelayDeviceCount(res.devices.length);
    return res.devices;
  }, []);

  const renameRelayDevice = useCallback(
    async (name: string, targetDeviceId?: string): Promise<boolean> => {
      const client = relayClientRef.current;
      const cleanName = sanitizeDeviceName(name);
      if (!cleanName) throw new Error("设备名称不能为空");
      const isSelfTarget = !targetDeviceId || targetDeviceId === deviceIdRef.current;
      const wsEpoch = workspaceEpochRef.current || undefined;
      const writeToken = activeWriteTokenRef.current ?? undefined;
      if (!client || client.status !== "online") {
        if (isSelfTarget) {
          // P2-07: 离线重命名先落盘再更新 UI，拒绝吞错伪报成功
          try {
            await tauri.settingsSet(DEVICE_NAME_SETTING, cleanName, wsEpoch, writeToken);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "本地存储写入失败";
            toast(`保存本机设备名称失败：${msg}`, "error");
            return false;
          }
          deviceNameRef.current = cleanName;
          setDeviceName(cleanName);
          toast("已保存本机设备名称，上线后将自动同步", "info");
          return true;
        }
        toast("请先连接私人中继", "error");
        return false;
      }
      const res = await client.renameDevice(cleanName, targetDeviceId);
      if (!res.ok) {
        // P2-03: 协议不匹配错误时强制重拉远端权威设备列表
        if (res.protocolError) {
          await refreshRelayDevices().catch(() => {});
        }
        toast(res.error || "重命名设备失败", "error");
        return false;
      }
      const effectiveTarget = res.deviceId || targetDeviceId || deviceIdRef.current;
      const confirmedName = res.deviceName ?? cleanName;
      if (effectiveTarget && effectiveTarget === deviceIdRef.current) {
        try {
          await tauri.settingsSet(DEVICE_NAME_SETTING, confirmedName, wsEpoch, writeToken);
        } catch (err) {
          const msg = err instanceof Error ? err.message : "本地存储写入失败";
          await refreshRelayDevices().catch(() => {});
          toast(`中继端已更新设备名称为「${confirmedName}」，但本机保存失败（${msg}），重启后可能恢复旧名称`, "error");
          return false;
        }
        deviceNameRef.current = confirmedName;
        setDeviceName(confirmedName);
      }
      await refreshRelayDevices().catch(() => {});
      return true;
    },
    [refreshRelayDevices, toast],
  );

  const revokeRelayDevice = useCallback(
    async (targetDeviceId: string): Promise<boolean> => {
      const client = relayClientRef.current;
      if (!client || client.status !== "online") {
        toast("请先连接私人中继", "error");
        return false;
      }
      const res = await client.revokeDevice(targetDeviceId);
      if (!res.ok) {
        // P2-03: 协议不匹配时重拉权威设备列表
        if (res.protocolError) {
          await refreshRelayDevices().catch(() => {});
        }
        toast(res.error || "移除设备失败", "error");
        return false;
      }
      if (typeof res.deviceCount === "number") {
        relayDeviceCountRef.current = res.deviceCount;
        setRelayDeviceCount(res.deviceCount);
      }
      setRelayDevices((prev) => prev.filter((d) => d.deviceId !== targetDeviceId));
      return true;
    },
    [refreshRelayDevices, toast],
  );

  const requestHistorySync = useCallback(
    async (targetDeviceId: string, targetDeviceName?: string): Promise<boolean> => {
      const client = relayClientRef.current;
      const myFpr = normalizeFpr(identityRef.current?.fingerprint);
      const myDeviceId = deviceIdRef.current;
      if (!client || client.status !== "online") {
        toast("请先连接私人中继", "error");
        return false;
      }
      if (!relayDeviceSyncEnabledRef.current) {
        toast("当前私人中继暂不支持多端历史同步", "error");
        return false;
      }
      if (!myFpr || !myDeviceId || !isValidDeviceId(targetDeviceId) || targetDeviceId === myDeviceId) {
        toast("请选择其他在线设备发起同步", "error");
        return false;
      }
      if (outgoingHistoryRuntimeRef.current) {
        toast("已有正在进行的历史同步任务", "info");
        return false;
      }
      const startEpoch = sessionEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const startConnGen = client.getConnectionGen();
      const sessionId = generateHistorySessionId();
      const pairCode = deriveHistoryPairCode(myFpr, sessionId, myDeviceId, targetDeviceId);
      const createdAt = Date.now();
      const expiresAt = createdAt + HISTORY_SESSION_TTL_MS;
      const label = sanitizeDeviceName(targetDeviceName) || targetDeviceId.slice(0, 8);

      const rt = {
        sessionId,
        targetDeviceId,
        targetDeviceName: label,
        pairCode,
        expiresAt,
        phase: "awaiting_approval" as const,
        totalBatches: null as number | null,
        receivedBatchIdxs: new Set<number>(),
        donePayload: null as HistoryDonePayload | null,
        importedContacts: 0,
        skippedContacts: 0,
        importedGroups: 0,
        importedMessages: 0,
        skippedMessages: 0,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 0,
        omittedContacts: 0,
        omittedGroups: 0,
        omittedMessages: 0,
        truncatedByBatchCap: false,
        expiryTimer: null as ReturnType<typeof setTimeout> | null,
        batchQueue: Promise.resolve(),
        cancelled: false,
        client,
        connGen: startConnGen,
        startEpoch,
        writeToken,
      };
      outgoingHistoryRuntimeRef.current = rt;
      rt.expiryTimer = setTimeout(() => {
        if (outgoingHistoryRuntimeRef.current !== rt || rt.phase !== "awaiting_approval") return;
        rt.cancelled = true;
        clearPendingHistorySyncSends({ sessionId: rt.sessionId, role: "requester" }, "history_sync_timeout");
        outgoingHistoryRuntimeRef.current = null;
        setOutgoingHistorySync((prev) =>
          prev && prev.sessionId === rt.sessionId
            ? { ...prev, phase: "error", error: "等待对方设备确认超时，请重试" }
            : prev,
        );
      }, HISTORY_SESSION_TTL_MS);

      setOutgoingHistorySync({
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
        importedGroups: 0,
        importedMessages: 0,
        skippedMessages: 0,
        totalContacts: 0,
        totalGroups: 0,
        totalMessages: 0,
        omittedContacts: 0,
        omittedGroups: 0,
        omittedMessages: 0,
        truncatedByBatchCap: false,
        error: null,
      });

      const isReqCurrent = () => outgoingHistoryRuntimeRef.current === rt && !rt.cancelled;
      const sendRes = await emitHistorySyncPayload(
        targetDeviceId,
        sessionId,
        {
          v: 1,
          kind: "pigeon-history-req",
          sessionId,
          fromDeviceId: myDeviceId,
          toDeviceId: targetDeviceId,
          requesterName: deviceNameRef.current || defaultDeviceName(),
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
        if (outgoingHistoryRuntimeRef.current === rt) {
          rt.cancelled = true;
          if (rt.expiryTimer) {
            clearTimeout(rt.expiryTimer);
            rt.expiryTimer = null;
          }
          clearPendingHistorySyncSends({ sessionId, role: "requester" }, sendRes.error || "history_req_failed");
          outgoingHistoryRuntimeRef.current = null;
          setOutgoingHistorySync((prev) =>
            prev && prev.sessionId === sessionId
              ? { ...prev, phase: "error", error: sendRes.error || "发送历史同步请求失败，请确认连接正常" }
              : prev,
          );
        }
        return false;
      }
      return true;
    },
    [clearPendingHistorySyncSends, emitHistorySyncPayload, toast],
  );

  const rejectHistorySync = useCallback(
    async (reason: HistoryRejectReason = "denied"): Promise<void> => {
      const inc = incomingHistoryRuntimeRef.current;
      const myDeviceId = deviceIdRef.current;
      if (!inc) return;
      inc.cancelled = true;
      if (inc.expiryTimer) {
        clearTimeout(inc.expiryTimer);
        inc.expiryTimer = null;
      }
      clearPendingHistorySyncSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_rejected");
      for (const w of inc.ackWaiters.values()) {
        clearTimeout(w.timer);
        w.reject(new Error("history_sync_rejected"));
      }
      inc.ackWaiters.clear();
      incomingHistoryRuntimeRef.current = null;
      setIncomingHistorySync((prev) =>
        prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "rejected", error: null } : prev,
      );
      if (myDeviceId) {
        await emitHistorySyncPayload(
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
    },
    [clearPendingHistorySyncSends, emitHistorySyncPayload],
  );

  const approveHistorySync = useCallback(async (): Promise<void> => {
    const inc = incomingHistoryRuntimeRef.current;
    const myDeviceId = deviceIdRef.current;
    if (!inc || inc.phase !== "awaiting_approval" || inc.cancelled || !myDeviceId) return;
    if (Date.now() > inc.expiresAt) {
      await rejectHistorySync("expired");
      return;
    }
    const isIncCurrent = () =>
      incomingHistoryRuntimeRef.current === inc &&
      !inc.cancelled &&
      sessionEpochRef.current === inc.startEpoch &&
      activeWriteTokenRef.current === inc.writeToken &&
      relayClientRef.current === inc.client &&
      inc.client.status === "online" &&
      inc.client.getConnectionGen() === inc.connGen;
    if (!isIncCurrent()) return;

    if (inc.expiryTimer) {
      clearTimeout(inc.expiryTimer);
      inc.expiryTimer = null;
    }
    inc.phase = "sending";
    setIncomingHistorySync((prev) =>
      prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "sending", sentBatches: 0, error: null } : prev,
    );

    const sendBinding = {
      client: inc.client,
      connGen: inc.connGen,
      startEpoch: inc.startEpoch,
      writeToken: inc.writeToken,
      isStillValid: isIncCurrent,
      awaitRelayAck: { role: "responder" as const },
    };

    try {
      const acceptRes = await emitHistorySyncPayload(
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
          }, HISTORY_BATCH_ACK_TIMEOUT_MS);
          inc.ackWaiters.set(batch.batchIdx, { resolve, reject, timer });
        });
        // P1-08: 立即挂载拒绝兜底，防止在 emitHistorySyncPayload 封装期间取消会话时触发 unhandledRejection
        ackPromise.catch(() => {});
        const sentRes = await emitHistorySyncPayload(inc.requesterDeviceId, inc.sessionId, batch, sendBinding);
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
        setIncomingHistorySync((prev) =>
          prev && prev.sessionId === inc.sessionId ? { ...prev, sentBatches: inc.sentBatches } : prev,
        );
        if (i + 1 < inc.batches.length) {
          await new Promise<void>((r) => setTimeout(r, HISTORY_SEND_PACING_MS));
        }
      }

      if (!isIncCurrent()) return;
      // P1-16: 在派发 pigeon-history-done 之前预先绑定预期批次数、会话/连接与双向独立确认状态，
      // 确保即使接收端 done-ack 早于中继 sync_ack 到达也不会丢失，并严格拦截 totalBatches 不一致的确认帧
      clearAwaitingDoneAckResponder();
      const doneTracker = {
        sessionId: inc.sessionId,
        requesterDeviceId: inc.requesterDeviceId,
        expectedTotalBatches: inc.batches.length,
        relayDoneAccepted: false,
        receiverDoneConfirmed: false,
        client: inc.client,
        connGen: inc.connGen,
        timer: null as ReturnType<typeof setTimeout> | null,
      };
      doneTracker.timer = setTimeout(() => {
        clearAwaitingDoneAckResponder(doneTracker);
      }, HISTORY_RECEIVE_IDLE_TIMEOUT_MS);
      awaitingDoneAckResponderRef.current = doneTracker;

      const doneRes = await emitHistorySyncPayload(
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
      incomingHistoryRuntimeRef.current = null;
      setIncomingHistorySync((prev) =>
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
      if (incomingHistoryRuntimeRef.current !== inc || inc.cancelled) return;
      inc.cancelled = true;
      clearAwaitingDoneAckResponder();
      clearPendingHistorySyncSends({ sessionId: inc.sessionId, role: "responder" }, "history_send_failed");
      for (const w of inc.ackWaiters.values()) {
        clearTimeout(w.timer);
      }
      inc.ackWaiters.clear();
      incomingHistoryRuntimeRef.current = null;
      const msg = err instanceof Error ? err.message : "历史记录发送失败";
      setIncomingHistorySync((prev) =>
        prev && prev.sessionId === inc.sessionId ? { ...prev, phase: "error", error: msg } : prev,
      );
    }
  }, [clearAwaitingDoneAckResponder, clearPendingHistorySyncSends, emitHistorySyncPayload, rejectHistorySync]);

  const cancelHistorySync = useCallback(
    async (role: "responder" | "requester"): Promise<void> => {
      const myDeviceId = deviceIdRef.current;
      if (role === "responder") {
        clearAwaitingDoneAckResponder();
        const inc = incomingHistoryRuntimeRef.current;
        if (!inc) return;
        inc.cancelled = true;
        if (inc.expiryTimer) {
          clearTimeout(inc.expiryTimer);
          inc.expiryTimer = null;
        }
        clearPendingHistorySyncSends({ sessionId: inc.sessionId, role: "responder" }, "history_sync_cancelled");
        for (const w of inc.ackWaiters.values()) {
          clearTimeout(w.timer);
          w.reject(new Error("history_sync_cancelled"));
        }
        inc.ackWaiters.clear();
        incomingHistoryRuntimeRef.current = null;
        setIncomingHistorySync((prev) =>
          prev && prev.sessionId === inc.sessionId
            ? { ...prev, phase: "cancelled", error: "已在本机取消同步" }
            : prev,
        );
        if (myDeviceId) {
          await emitHistorySyncPayload(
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

      const out = outgoingHistoryRuntimeRef.current;
      if (!out) return;
      out.cancelled = true;
      if (out.expiryTimer) {
        clearTimeout(out.expiryTimer);
        out.expiryTimer = null;
      }
      clearPendingHistorySyncSends({ sessionId: out.sessionId, role: "requester" }, "history_sync_cancelled");
      outgoingHistoryRuntimeRef.current = null;
      setOutgoingHistorySync((prev) =>
        prev && prev.sessionId === out.sessionId
          ? { ...prev, phase: "cancelled", error: "已在本机取消同步" }
          : prev,
      );
      if (myDeviceId) {
        await emitHistorySyncPayload(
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
    },
    [clearPendingHistorySyncSends, emitHistorySyncPayload],
  );

  const dismissHistorySyncModal = useCallback(
    (role: "responder" | "requester") => {
      if (role === "responder") {
        if (incomingHistoryRuntimeRef.current) {
          void cancelHistorySync("responder");
        }
        setIncomingHistorySync(null);
      } else {
        if (outgoingHistoryRuntimeRef.current) {
          void cancelHistorySync("requester");
        }
        setOutgoingHistorySync(null);
      }
    },
    [cancelHistorySync],
  );

  const getRelayHiddenForUrl = useCallback(
    (rawUrl: string): boolean => {
      const trimmed = rawUrl.trim();
      if (!trimmed) return false;
      try {
        const canonical = normalizeRelayUrl(trimmed, { allowInsecure: true });
        return relayVisibilityMap[canonical] === true;
      } catch {
        return false;
      }
    },
    [relayVisibilityMap],
  );

  const setRelayHidden = useCallback(
    async (hidden: boolean, targetUrl?: string): Promise<boolean> => {
      if (!unlockedRef.current || !identityRef.current || !pgp.isUnlocked()) {
        toast("请先解锁私钥后再修改中继可见性", "error");
        return false;
      }
      const rawTarget = targetUrl !== undefined ? targetUrl : relayUrlRef.current;
      let canonical: string;
      try {
        canonical = normalizeRelayUrl(rawTarget, { allowInsecure: allowInsecureRoomUrls });
      } catch (err) {
        toast(err instanceof Error ? err.message : "请先输入有效的中继地址", "error");
        return false;
      }

      const guard: SessionWriteGuard = {
        startEpoch: sessionEpochRef.current,
        writeToken: activeWriteTokenRef.current,
      };
      const visSeq = ++relayVisibilitySeqRef.current;
      const isCurrentOp = () => isWriteGuardActive(guard) && relayVisibilitySeqRef.current === visSeq;

      const persistVisibility = async (): Promise<boolean> =>
        enqueueRelaySettingsWrite(async () => {
          if (!isCurrentOp()) return false;
          const latestVisMap = new Map(relayVisibilityMapRef.current);
          const visEnc = await pqSession.encryptLocalStringWithSession(
            null,
            encodeRelayVisibilityMap(latestVisMap),
            "relay-visibility",
          );
          if (!isCurrentOp()) return false;
          const entries: Array<{ key: string; value: string }> = [
            { key: RELAY_VISIBILITY_SETTING, value: visEnc },
          ];
          if (relayUrlRef.current === canonical) {
            const latestHidden = relayVisibilityMapRef.current.get(canonical) ?? hidden;
            const recPayload = encodeRelaySecretRecord(canonical, relaySecretRef.current, latestHidden);
            const recEnc = await pqSession.encryptLocalStringWithSession(null, recPayload, "relay-secret");
            if (!isCurrentOp()) return false;
            if (workspaceEpochRef.current) {
              entries.push({ key: "relaySecretEnc", value: recEnc });
              entries.push({ key: "relayUrl", value: canonical });
            } else {
              // 无工作区代次时仅写权威单键 relaySecretEnc（内含 hidden），避免非原子多键写入
              entries.length = 0;
              entries.push({ key: "relaySecretEnc", value: recEnc });
            }
          }
          return commitSettingsEntriesAtomic(entries, isCurrentOp);
        });

      const client = relayClientRef.current;
      const isOnlineActiveTarget = Boolean(client && client.status === "online" && relayUrlRef.current === canonical);

      if (isOnlineActiveTarget && client) {
        const hadPrev = relayVisibilityMapRef.current.has(canonical);
        const prevVal = relayVisibilityMapRef.current.get(canonical);
        const prevActiveHidden = relayHiddenRef.current;
        const restorePrevMap = () => {
          const rollback = new Map(relayVisibilityMapRef.current);
          if (hadPrev && prevVal !== undefined) rollback.set(canonical, prevVal);
          else rollback.delete(canonical);
          relayVisibilityMapRef.current = rollback;
          setRelayVisibilityMap(visibilityMapToRecord(rollback));
          if (relayUrlRef.current === canonical) {
            relayHiddenRef.current = prevActiveHidden;
            setRelayHiddenState(prevActiveHidden);
          }
        };

        setRelayVisibilityBusy(true);
        try {
          // P1-2: 隐藏操作先持久化本地待生效意图（UI 已确认徽章仍严格等待 visibility_ok），防止确认后落盘失败导致下次解锁静默公开
          if (hidden) {
            const intentMap = new Map(relayVisibilityMapRef.current);
            intentMap.set(canonical, true);
            relayVisibilityMapRef.current = intentMap;
            setRelayVisibilityMap(visibilityMapToRecord(intentMap));
            relayHiddenRef.current = true;
            setRelayHiddenState(true);
            try {
              const preCommitted = await persistVisibility();
              if (!preCommitted) {
                if (isCurrentOp()) {
                  restorePrevMap();
                }
                return false;
              }
            } catch {
              if (isCurrentOp()) {
                restorePrevMap();
                toast("保存隐藏偏好失败，未向中继提交更改", "error");
              }
              return false;
            }
          }

          const res = await client.setDiscoverable(!hidden);
          if (!isWriteGuardActive(guard) || relayClientRef.current !== client || relayUrlRef.current !== canonical) {
            return false;
          }
          if (!res.ok) {
            if (hidden && isCurrentOp()) {
              restorePrevMap();
              await persistVisibility().catch(() => false);
            }
            if (res.unsupported) {
              toast("当前私人中继不支持隐藏开关，请升级服务端；状态未更改", "error");
            } else {
              toast(`更新可见性失败：${res.error || "请稍后重试"}`, "error");
            }
            return false;
          }
          // 仅在收到服务端 visibility_ok 明确确认后才更新 confirmed 徽章
          const nextMap = new Map(relayVisibilityMapRef.current);
          nextMap.set(canonical, hidden);
          relayVisibilityMapRef.current = nextMap;
          setRelayVisibilityMap(visibilityMapToRecord(nextMap));
          relayHiddenRef.current = hidden;
          setRelayHiddenState(hidden);
          setRelayServerHidden(hidden);
          if (!hidden) {
            relayExplicitDiscoverableRef.current = null;
          }
          try {
            const committed = await persistVisibility();
            if (!committed) return false;
          } catch {
            if (isCurrentOp()) {
              toast("服务端已更新，但本机保存偏好失败，下次重连前请确认", "info");
            }
            return true;
          }
          if (isCurrentOp()) {
            toast(hidden ? "已在此中继中隐藏自己" : "已恢复为同中继成员可见", "success");
          }
          return true;
        } finally {
          if (isWriteGuardActive(guard)) setRelayVisibilityBusy(false);
        }
      }

      // 离线/连接前设置：同步写入内存映射（确保紧随其后的首次 handshake 零暴露窗口），并经 SessionWriteGuard 原子加密落盘
      const hadPrev = relayVisibilityMapRef.current.has(canonical);
      const prevVal = relayVisibilityMapRef.current.get(canonical);
      const prevActiveHidden = relayHiddenRef.current;
      const nextMap = new Map(relayVisibilityMapRef.current);
      nextMap.set(canonical, hidden);
      relayVisibilityMapRef.current = nextMap;
      setRelayVisibilityMap(visibilityMapToRecord(nextMap));
      if (relayUrlRef.current === canonical) {
        relayHiddenRef.current = hidden;
        setRelayHiddenState(hidden);
      }
      setRelayVisibilityBusy(true);
      try {
        const committed = await persistVisibility();
        if (!committed) return false;
        return true;
      } catch {
        if (isCurrentOp()) {
          const rollback = new Map(relayVisibilityMapRef.current);
          if (hadPrev && prevVal !== undefined) rollback.set(canonical, prevVal);
          else rollback.delete(canonical);
          relayVisibilityMapRef.current = rollback;
          setRelayVisibilityMap(visibilityMapToRecord(rollback));
          if (relayUrlRef.current === canonical) {
            relayHiddenRef.current = prevActiveHidden;
            setRelayHiddenState(prevActiveHidden);
          }
          toast("保存隐藏偏好失败，请解锁后重试", "error");
        }
        return false;
      } finally {
        if (isWriteGuardActive(guard)) setRelayVisibilityBusy(false);
      }
    },
    [allowInsecureRoomUrls, commitSettingsEntriesAtomic, enqueueRelaySettingsWrite, isWriteGuardActive, toast],
  );

  const listRelayDirectory = useCallback(
    async (opts?: {
      query?: string;
      limit?: number;
      offset?: number;
      signal?: AbortSignal;
      expectedRelayUrl?: string;
      expectedConnGen?: number;
    }): Promise<RelayDirectoryResult> => {
      const client = relayClientRef.current;
      if (relayStatus !== "online" || !client) {
        throw new Error("请先连接私人中继");
      }
      const assertSameRelay = () => {
        if (opts?.expectedRelayUrl) {
          const cur = relayUrlRef.current ? normalizeRelayUrl(relayUrlRef.current, { allowInsecure: true }) : "";
          const exp = normalizeRelayUrl(opts.expectedRelayUrl, { allowInsecure: true });
          if (cur !== exp) throw new Error("中继连接已切换，请重新查询");
        }
        if (opts?.expectedConnGen !== undefined && relayConnGenRef.current !== opts.expectedConnGen) {
          throw new Error("中继连接已切换，请重新查询");
        }
        if (relayClientRef.current !== client) {
          throw new Error("中继连接已切换，请重新查询");
        }
      };
      assertSameRelay();
      const res = await client.listDirectory({
        query: opts?.query,
        limit: opts?.limit,
        offset: opts?.offset,
        signal: opts?.signal,
      });
      assertSameRelay();
      if (!res.unsupported) {
        setRelayDirectoryEnabled(res.enabled);
      }
      return res;
    },
    [relayStatus],
  );

  // ---------- Serverless 单房间多端点管理 ----------

  const abortStatusPoll = useCallback((endpointId: string) => {
    const prev = statusPollAbortersRef.current.get(endpointId);
    if (prev) {
      prev.abort();
      statusPollAbortersRef.current.delete(endpointId);
    }
    statusPollInFlightRef.current.delete(endpointId);
  }, []);

  const persistRoomEndpoints = useCallback(
    async (
      next: RoomEndpoint[],
      guard: SessionWriteGuard,
      opts?: {
        expectedEndpoint?: {
          id: string;
          url?: string;
          pendingToken?: string | null;
          revision?: number;
        };
        signal?: AbortSignal;
        rebuildFromCurrent?: (curList: RoomEndpoint[]) => RoomEndpoint[] | null;
      },
    ): Promise<boolean> => {
      const checkGuardAndPreconds = (): boolean => {
        if (!isWriteGuardActive(guard) || opts?.signal?.aborted) return false;
        if (opts?.expectedEndpoint) {
          const cur = roomEndpointsRef.current.find((e) => e.id === opts.expectedEndpoint!.id);
          if (!cur) return false;
          if (opts.expectedEndpoint.url !== undefined && cur.url !== opts.expectedEndpoint.url) return false;
          if (
            opts.expectedEndpoint.pendingToken !== undefined &&
            (cur.pendingToken ?? null) !== opts.expectedEndpoint.pendingToken
          ) {
            return false;
          }
          if (opts.expectedEndpoint.revision !== undefined && (cur.revision ?? 0) !== opts.expectedEndpoint.revision) {
            return false;
          }
        }
        return true;
      };
      if (!checkGuardAndPreconds()) return false;
      // 先在锁外完成初始静态加密（避免测试或慢加密阻塞无关并发编辑），再在串行写队列内二次核验并原子提交
      const baselineJson = JSON.stringify(roomEndpointsRef.current);
      const initialEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(next), "endpoints");
      if (!checkGuardAndPreconds()) return false;
      return withEndpointWriteLock(async () => {
        if (!checkGuardAndPreconds()) return false;
        let finalList = next;
        let finalEnc = initialEnc;
        if (opts?.rebuildFromCurrent && JSON.stringify(roomEndpointsRef.current) !== baselineJson) {
          const rebuilt = opts.rebuildFromCurrent(roomEndpointsRef.current);
          if (!rebuilt) return false;
          finalList = rebuilt;
          finalEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(finalList), "endpoints");
          if (!checkGuardAndPreconds()) return false;
        }
        const committed = await commitSettingsEntriesAtomic(
          [{ key: "roomEndpoints", value: finalEnc }],
          checkGuardAndPreconds,
        );
        if (!committed) return false;
        roomEndpointsRef.current = finalList;
        setRoomEndpoints(finalList);
        return true;
      });
    },
    [commitSettingsEntriesAtomic, isWriteGuardActive, withEndpointWriteLock],
  );

  const commitEndpointTransition = useCallback(
    async (opts: {
      guard: SessionWriteGuard;
      endpointId: string;
      expected?: {
        url?: string;
        pendingToken?: string | null;
        revision?: number;
      };
      signal?: AbortSignal;
      buildNext: (cur: RoomEndpoint) => RoomEndpoint | null;
    }): Promise<{ committed: true; endpoint: RoomEndpoint } | { committed: false }> => {
      const checkPreconds = (): RoomEndpoint | null => {
        if (!isWriteGuardActive(opts.guard) || opts.signal?.aborted) return null;
        const cur = roomEndpointsRef.current.find((e) => e.id === opts.endpointId);
        if (!cur) return null;
        if (opts.expected?.url !== undefined && cur.url !== opts.expected.url) return null;
        if (
          opts.expected?.pendingToken !== undefined &&
          (cur.pendingToken ?? null) !== opts.expected.pendingToken
        ) {
          return null;
        }
        if (opts.expected?.revision !== undefined && (cur.revision ?? 0) !== opts.expected.revision) {
          return null;
        }
        return cur;
      };

      const preCur = checkPreconds();
      if (!preCur) return { committed: false };
      const preUpdated = opts.buildNext(preCur);
      if (!preUpdated) return { committed: false };
      const preList = roomEndpointsRef.current.map((e) => (e.id === preUpdated.id ? preUpdated : e));
      const baselineJson = JSON.stringify(roomEndpointsRef.current);
      const preEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(preList), "endpoints");
      if (!checkPreconds()) return { committed: false };

      return withEndpointWriteLock(async () => {
        const cur = checkPreconds();
        if (!cur) return { committed: false };
        let finalUpdated = preUpdated;
        let finalList = preList;
        let finalEnc = preEnc;
        if (JSON.stringify(roomEndpointsRef.current) !== baselineJson) {
          const rebuilt = opts.buildNext(cur);
          if (!rebuilt) return { committed: false };
          finalUpdated = rebuilt;
          finalList = roomEndpointsRef.current.map((e) => (e.id === finalUpdated.id ? finalUpdated : e));
          finalEnc = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(finalList), "endpoints");
          if (!checkPreconds()) return { committed: false };
        }
        const committed = await commitSettingsEntriesAtomic(
          [{ key: "roomEndpoints", value: finalEnc }],
          () => Boolean(checkPreconds()),
        );
        if (!committed) return { committed: false };
        roomEndpointsRef.current = finalList;
        setRoomEndpoints(finalList);
        return { committed: true, endpoint: finalUpdated };
      });
    },
    [commitSettingsEntriesAtomic, isWriteGuardActive, withEndpointWriteLock],
  );

  const handlePendingApprovalRef = useRef<(ep: RoomEndpoint, info: RoomPendingApprovalEvent) => void>(() => {});
  const handleRoomStateRef = useRef<(ep: RoomEndpoint, state: RoomStateEvent) => Promise<void>>(async () => {});
  const handleRoomMessageRef = useRef<
    (ep: RoomEndpoint, from: string, msgId: string, blocks: string[], createdAt: number, queueId?: string) => Promise<void>
  >(async () => {});

  const getEndpointManager = useCallback((): EndpointManager => {
    const curGuard: SessionWriteGuard = {
      startEpoch: sessionEpochRef.current,
      writeToken: activeWriteTokenRef.current,
    };
    if (
      endpointManagerRef.current &&
      endpointManagerSessionRef.current &&
      (endpointManagerSessionRef.current.startEpoch !== curGuard.startEpoch ||
        endpointManagerSessionRef.current.writeToken !== curGuard.writeToken)
    ) {
      endpointManagerRef.current.disconnectAll();
      endpointManagerRef.current = null;
      endpointManagerSessionRef.current = null;
    }
    if (!endpointManagerRef.current) {
      const boundGuard = { ...curGuard };
      const isMgrActive = () =>
        endpointManagerRef.current === mgr && isWriteGuardActive(boundGuard);
      const mgr = new EndpointManager({
        identity: {
          getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
          getBundle: () => {
            try {
              return JSON.stringify(buildMyBundle());
            } catch {
              return null;
            }
          },
          getFingerprint: () => identityRef.current?.fingerprint ?? null,
          canSign: () => pgp.isUnlocked(),
        },
        fetchImpl: roomFetch,
        socketFactory: roomSocketFactory,
        allowInsecure: allowInsecureRoomUrls,
        getToken: (url) => {
          const fpr = identityRef.current?.fingerprint;
          if (!fpr || !isWriteGuardActive(boundGuard)) return null;
          return sessionTokensRef.current.get(roomTokenKey(url, fpr)) ?? null;
        },
        setToken: (url, t) => {
          if (!isMgrActive()) return;
          const fpr = identityRef.current?.fingerprint;
          if (!fpr) return;
          const k = roomTokenKey(url, fpr);
          if (t) sessionTokensRef.current.set(k, t);
          else sessionTokensRef.current.delete(k);
          void persistSessionTokens(null, boundGuard);
        },
        handlers: {
          onRuntimeChange: (endpointId, runtime) => {
            if (!isMgrActive()) return;
            setRoomRuntimes((prev) => ({ ...prev, [endpointId]: runtime }));
          },
          onRoomState: async (ep, state) => {
            if (!isMgrActive()) return;
            await handleRoomStateRef.current(ep, state);
          },
          onPendingApproval: (ep, info) => {
            if (!isMgrActive()) return;
            handlePendingApprovalRef.current(ep, info);
          },
          onMessage: async (ep, from, msgId, blocks, createdAt, queueId) => {
            if (!isMgrActive()) return;
            await handleRoomMessageRef.current(ep, from, msgId, blocks, createdAt, queueId);
          },
          onSentAck: (_endpointId, msgId, delivered, queued, failedRecipients) => {
            if (!isMgrActive()) return;
            if (delivered === 0 && queued === 0) {
              settlePendingAck(msgId, "failed");
              toast("房间内暂无其他可送达成员，消息未投递", "error");
              return;
            }
            if (failedRecipients && failedRecipients.length > 0) {
              settlePendingAck(msgId, "partial");
              toast(`消息已部分送达，${failedRecipients.length} 位成员的离线队列已满`, "error");
              return;
            }
            // P1-11: 当部分成员已送达且另有成员仍在服务端排队时，保留 queued 提示而非混同为全部已送达
            settlePendingAck(msgId, queued > 0 ? "queued" : "sent");
          },
          onSendError: (_endpointId, msgId, code, message) => {
            if (!isMgrActive()) return;
            const isActiveFileWaiter = packetAckWaitersRef.current.has(msgId);
            settlePendingAck(msgId, "failed", { code, message });
            if (isActiveFileWaiter && (code === "queue_full" || code === "rate_limited")) {
              return;
            }
            toast(`消息发送失败：${message}`, "error");
          },
          onError: (ep, _code, message, fatal) => {
            if (!isMgrActive()) return;
            if (fatal) toast(`房间「${ep.name}」：${message}`, "error");
          },
        },
      });
      endpointManagerRef.current = mgr;
      endpointManagerSessionRef.current = boundGuard;
    }
    return endpointManagerRef.current;
  }, [allowInsecureRoomUrls, buildMyBundle, isWriteGuardActive, persistSessionTokens, roomFetch, roomSocketFactory, settlePendingAck, toast]);

  const connectSavedRoomEndpoints = useCallback(
    (list?: RoomEndpoint[]) => {
      if (demoMode) return;
      const targets = list ?? roomEndpointsRef.current;
      if (targets.length === 0 || !identityRef.current || !pgp.isUnlocked()) return;
      const mgr = getEndpointManager();
      for (const ep of targets) {
        try {
          // P1-06: 已保存的旧明文非回环端点在重连时同样执行 HTTPS 校验，拒绝明文外发凭据
          normalizeRoomHttpUrl(ep.url, { allowInsecure: allowInsecureRoomUrls });
        } catch (err) {
          toast(`房间「${ep.name}」地址不安全，已阻止自动连接：${err instanceof Error ? err.message : String(err)}`, "error");
          continue;
        }
        mgr.connect(ep);
      }
    },
    [allowInsecureRoomUrls, demoMode, getEndpointManager, toast],
  );

  const probeRelay = useCallback(
    async (url: string) => {
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        return await probeRelayEndpoint(url, roomFetch, { allowInsecure: allowInsecureRoomUrls, signal: ctrl.signal });
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch],
  );

  const probeRoom = useCallback(
    async (url: string) => {
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        return await probeRoomEndpoint(url, roomFetch, { allowInsecure: allowInsecureRoomUrls, signal: ctrl.signal });
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch],
  );

  handlePendingApprovalRef.current = (ep: RoomEndpoint, info: RoomPendingApprovalEvent) => {
    const guard: SessionWriteGuard = {
      startEpoch: sessionEpochRef.current,
      writeToken: activeWriteTokenRef.current,
    };
    if (!isWriteGuardActive(guard)) return;
    const latest = roomEndpointsRef.current.find((e) => e.id === ep.id);
    if (!latest) return;
    const expected = { id: latest.id, url: latest.url, revision: latest.revision ?? 0 };
    abortStatusPoll(latest.id);
    endpointManagerRef.current?.disconnect(latest.id);
    void commitEndpointTransition({
      guard,
      endpointId: latest.id,
      expected: { url: expected.url, revision: expected.revision },
      buildNext: (cur) => ({
        ...cur,
        approvalStatus: "pending",
        approvalReason: null,
        pendingToken: info.pendingToken,
        pendingNote: info.note || cur.pendingNote || null,
        revision: (cur.revision ?? 0) + 1,
        wasApproved: false,
      }),
    })
      .then((res) => {
        if (
          !res.committed ||
          !isWriteGuardActive(guard) ||
          roomEndpointsRef.current.find((e) => e.id === res.endpoint.id)?.revision !== res.endpoint.revision
        ) {
          return;
        }
        getEndpointManager().connect(res.endpoint);
        setView({ type: "room", endpointId: res.endpoint.id });
        toast(`已向「${res.endpoint.name}」提交入群申请，等待管理员审批`, "info");
      })
      .catch(() => {});
  };

  const joinRoomEndpoint = useCallback(
    async (opts: {
      url: string;
      secret?: string;
      alias?: string;
      expectedPeerFpr?: string;
      note?: string;
    }): Promise<RoomEndpoint> => {
      const startEpoch = sessionEpochRef.current;
      if (demoMode) throw new Error("演示模式已隔离真实网络，请关闭 ?demo=1 后创建独立身份");
      if (!identityRef.current) throw new Error("请先创建或导入身份");
      if (!pgp.isUnlocked()) throw new Error("请先解锁私钥，才能加入加密房间");

      const normalizedUrl = normalizeRoomHttpUrl(opts.url, { allowInsecure: allowInsecureRoomUrls });
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      let health: RoomHealthInfo;
      try {
        health = await probeRoomEndpoint(normalizedUrl, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
      if (sessionEpochRef.current !== startEpoch || !identityRef.current || !pgp.isUnlocked()) {
        throw new Error("会话已锁定，加入房间操作已中止");
      }
      if (health.storageReady === false) {
        throw new Error("该房间服务端尚未配置持久化存储（如 Upstash Redis），请先完成服务端环境变量配置");
      }
      const secret = opts.secret?.trim() ?? "";
      if (health.requiresSecret && !secret) {
        throw new Error("该房间设置了加入口令，请填写房间口令");
      }

      const transport = health.transports.includes("ws") ? "ws" : "http";
      const displayName = opts.alias?.trim() || health.roomName;
      const expectedPeerFpr = opts.expectedPeerFpr ? normalizeFpr(opts.expectedPeerFpr) : null;
      const note = opts.note?.trim() ?? "";
      const myFpr = normalizeFpr(identityRef.current.fingerprint);

      const ensureLocalGroup = async (gid: string, createdAt: number) => {
        const prevGroup = groupsRef.current.find((g) => g.id === gid);
        const savedGroup = await tauri.groupUpsert({
          id: gid,
          name: displayName,
          creator: prevGroup?.creator ?? myFpr,
          members: prevGroup?.members?.length ? prevGroup.members : [myFpr],
          createdAt: prevGroup?.createdAt ?? createdAt,
        });
        if (sessionEpochRef.current !== startEpoch) throw new Error("会话已锁定，加入房间操作已中止");
        groupsRef.current = [...groupsRef.current.filter((x) => x.id !== savedGroup.id), savedGroup];
        setGroups(groupsRef.current);
        const prevMsgs = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesListByGroup(gid)));
        if (sessionEpochRef.current !== startEpoch) throw new Error("会话已锁定，加入房间操作已中止");
        messagesRef.current = { ...messagesRef.current, [gid]: prevMsgs };
        setMessages((m) => ({ ...m, [gid]: prevMsgs }));
      };

      const computeGroupId = (excludeId?: string) => {
        let gid = stableGroupIdForRoomUrl(normalizedUrl);
        const colliding = roomEndpointsRef.current.find(
          (e) => e.id !== excludeId && e.mode === "group" && e.groupId === gid && e.url !== normalizedUrl,
        );
        if (colliding) {
          gid = `${gid}_${toHex(nobleSha256(new TextEncoder().encode(`case:${normalizedUrl}`))).slice(0, 8)}`;
        }
        return gid;
      };

      const existing = roomEndpointsRef.current.find((e) => e.url === normalizedUrl);
      let pendingJoinOutcome: { pendingToken: string; note: string } | null = null;
      let joinedToken: string | null = null;
      if (health.mode === "group" && health.joinApproval) {
        const joinCtrl = new AbortController();
        inFlightAbortersRef.current.add(joinCtrl);
        try {
          const outcome = await submitSignedRoomJoin(normalizedUrl, {
            identity: {
              getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
              getBundle: () => {
                try {
                  return JSON.stringify(buildMyBundle());
                } catch {
                  return null;
                }
              },
              getFingerprint: () => identityRef.current?.fingerprint ?? null,
              canSign: () => pgp.isUnlocked(),
            },
            secret: secret || existing?.secret || "",
            note,
            roomScope: health.roomScope,
            fallbackRoomName: displayName,
            fetchImpl: roomFetch,
            allowInsecure: allowInsecureRoomUrls,
            signal: joinCtrl.signal,
          });
          if (sessionEpochRef.current !== startEpoch || !identityRef.current || !pgp.isUnlocked()) {
            throw new Error("会话已锁定，加入房间操作已中止");
          }
          if (outcome.kind === "pending") {
            pendingJoinOutcome = { pendingToken: outcome.pending.pendingToken, note: outcome.pending.note };
          } else {
            joinedToken = outcome.token;
          }
        } finally {
          inFlightAbortersRef.current.delete(joinCtrl);
        }
      }

      if (existing) {
        if (existing.mode !== health.mode) {
          throw new Error(
            `安全警告：房间「${existing.name}」服务端模式已变为 ${health.mode}，与本机已绑定模式 ${existing.mode} 冲突，已拒绝覆盖`,
          );
        }
        const guard: SessionWriteGuard = { startEpoch, writeToken: activeWriteTokenRef.current };
        const expectedExisting = { id: existing.id, url: existing.url, revision: existing.revision ?? 0 };
        abortStatusPoll(existing.id);
        const nextGroupId =
          pendingJoinOutcome ? existing.groupId : existing.groupId ?? (existing.mode === "group" ? computeGroupId(existing.id) : null);
        if (nextGroupId && !pendingJoinOutcome) {
          await ensureLocalGroup(nextGroupId, existing.createdAt);
        }
        const updated: RoomEndpoint = {
          ...existing,
          secret: secret || existing.secret,
          name: displayName || existing.name,
          mode: existing.mode,
          transport,
          groupId: nextGroupId,
          expectedPeerFpr: expectedPeerFpr ?? existing.expectedPeerFpr ?? null,
          limits: health.limits ?? existing.limits,
          approvalStatus: pendingJoinOutcome ? "pending" : null,
          approvalReason: null,
          pendingToken: pendingJoinOutcome ? pendingJoinOutcome.pendingToken : null,
          pendingNote: pendingJoinOutcome ? pendingJoinOutcome.note || note || null : null,
          revision: (existing.revision ?? 0) + 1,
          wasApproved: pendingJoinOutcome ? false : joinedToken ? true : existing.wasApproved,
        };
        const nextList = roomEndpointsRef.current.map((e) => (e.id === updated.id ? updated : e));
        if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
        if (joinedToken) {
          const stagedTokens = new Map(sessionTokensRef.current);
          stagedTokens.set(roomTokenKey(normalizedUrl, myFpr), joinedToken);
          const encEp = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(nextList), "endpoints");
          if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
          const encTok = await pqSession.encryptLocalStringWithSession(
            null,
            JSON.stringify(Object.fromEntries(stagedTokens.entries())),
            "tokens",
          );
          if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
          const committedJoin = await withEndpointWriteLock(async () => {
            const cur = roomEndpointsRef.current.find((e) => e.id === expectedExisting.id);
            if (!isWriteGuardActive(guard) || !cur || (cur.revision ?? 0) !== expectedExisting.revision) {
              return false;
            }
            const ok = await commitSettingsEntriesAtomic(
              [
                { key: "roomEndpoints", value: encEp },
                { key: ENCRYPTED_TOKENS_KEY, value: encTok },
              ],
              () => isWriteGuardActive(guard),
            );
            if (!ok) return false;
            roomEndpointsRef.current = nextList;
            setRoomEndpoints(nextList);
            sessionTokensRef.current = stagedTokens;
            return true;
          });
          if (!committedJoin) throw new Error("会话状态已变更，加入房间操作已中止");
        } else {
          if (
            !(await persistRoomEndpoints(nextList, guard, {
              expectedEndpoint: expectedExisting,
              rebuildFromCurrent: (curList) =>
                curList.map((e) => (e.id === updated.id ? updated : e)),
            }))
          ) {
            throw new Error("会话已锁定，加入房间操作已中止");
          }
        }
        if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
        getEndpointManager().connect(updated);
        if (pendingJoinOutcome) {
          setView({ type: "room", endpointId: updated.id });
          toast("已提交入群申请，等待群管理员同意", "info");
        } else if (updated.mode === "group" && updated.groupId) {
          setView({ type: "group", groupId: updated.groupId });
          toast(`已重新连接房间「${updated.name}」`, "info");
        } else if (updated.contactId !== null) {
          setView({ type: "chat", contactId: updated.contactId, endpointId: updated.id });
          toast(`已重新连接房间「${updated.name}」`, "info");
        } else {
          setView({ type: "room", endpointId: updated.id });
          toast(`已重新连接房间「${updated.name}」`, "info");
        }
        return updated;
      }

      const id = `ep_${randomMsgId().toLowerCase()}`;
      const groupId = !pendingJoinOutcome && health.mode === "group" ? computeGroupId() : null;
      // R7-P1-01: 确保用户显式新加入房间端点的 createdAt 严格晚于历史删除墓碑，使重新加房可重新同步成员，同时阻止既有端点复活并发/后续被删联系人
      let maxKnownDeleteTs = 0;
      for (const entry of contactSyncClockRef.current.values()) {
        if (entry.deletedAt && entry.deletedAt > maxKnownDeleteTs) {
          maxKnownDeleteTs = entry.deletedAt;
        }
      }
      const endpoint: RoomEndpoint = {
        id,
        url: normalizedUrl,
        secret,
        mode: health.mode,
        name: displayName,
        transport,
        contactId: null,
        groupId,
        expectedPeerFpr,
        limits: health.limits,
        approvalStatus: pendingJoinOutcome ? "pending" : null,
        approvalReason: null,
        pendingToken: pendingJoinOutcome ? pendingJoinOutcome.pendingToken : null,
        pendingNote: pendingJoinOutcome ? pendingJoinOutcome.note || note || null : null,
        revision: 1,
        wasApproved: pendingJoinOutcome ? false : Boolean(joinedToken),
        createdAt: Math.max(Date.now(), maxKnownDeleteTs + 1),
      };

      const guard: SessionWriteGuard = { startEpoch, writeToken: activeWriteTokenRef.current };
      if (groupId) {
        await ensureLocalGroup(groupId, endpoint.createdAt);
      }

      if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
      const nextList = [...roomEndpointsRef.current, endpoint];
      if (joinedToken) {
        const stagedTokens = new Map(sessionTokensRef.current);
        stagedTokens.set(roomTokenKey(normalizedUrl, myFpr), joinedToken);
        const encEp = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(nextList), "endpoints");
        if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
        const encTok = await pqSession.encryptLocalStringWithSession(
          null,
          JSON.stringify(Object.fromEntries(stagedTokens.entries())),
          "tokens",
        );
        if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
        const committedJoin = await withEndpointWriteLock(async () => {
          if (!isWriteGuardActive(guard)) return false;
          const latestList = [...roomEndpointsRef.current, endpoint];
          const finalEncEp =
            latestList.length === nextList.length
              ? encEp
              : await pqSession.encryptLocalStringWithSession(null, JSON.stringify(latestList), "endpoints");
          const ok = await commitSettingsEntriesAtomic(
            [
              { key: "roomEndpoints", value: finalEncEp },
              { key: ENCRYPTED_TOKENS_KEY, value: encTok },
            ],
            () => isWriteGuardActive(guard),
          );
          if (!ok) return false;
          roomEndpointsRef.current = latestList;
          setRoomEndpoints(latestList);
          sessionTokensRef.current = stagedTokens;
          return true;
        });
        if (!committedJoin) throw new Error("会话已锁定，加入房间操作已中止");
      } else {
        if (
          !(await persistRoomEndpoints(nextList, guard, {
            rebuildFromCurrent: (curList) => [...curList.filter((e) => e.id !== endpoint.id), endpoint],
          }))
        ) {
          throw new Error("会话已锁定，加入房间操作已中止");
        }
      }
      if (!isWriteGuardActive(guard)) throw new Error("会话已锁定，加入房间操作已中止");
      if (endpoint.mode === "dm" && expectedPeerFpr) {
        recordRoomBoundDmFpr(expectedPeerFpr);
      } else if (endpoint.mode === "group" && groupId) {
        recordRoomBoundGroupId(groupId);
      }
      getEndpointManager().connect(endpoint);

      if (pendingJoinOutcome) {
        setView({ type: "room", endpointId: endpoint.id });
        toast(`已向「${displayName}」提交入群申请，等待管理员审批`, "info");
      } else if (groupId) {
        setView({ type: "group", groupId });
        toast(`正在连接群聊房间「${displayName}」`, "success");
      } else {
        setView({ type: "room", endpointId: endpoint.id });
        toast(`正在连接私聊房间「${displayName}」`, "success");
      }
      return endpoint;
    },
    [abortStatusPoll, allowInsecureRoomUrls, buildMyBundle, commitSettingsEntriesAtomic, decryptMessageRows, demoMode, getEndpointManager, isWriteGuardActive, persistRoomEndpoints, recordRoomBoundDmFpr, recordRoomBoundGroupId, roomFetch, toast, withEndpointWriteLock],
  );

  const updateRoomEndpoint = useCallback(
    async (
      endpointId: string,
      patch: { url: string; secret: string; name?: string; note?: string },
    ): Promise<RoomEndpoint> => {
      const startEpoch = sessionEpochRef.current;
      if (demoMode) throw new Error("演示模式已隔离真实网络，请关闭 ?demo=1 后创建独立身份");
      if (!identityRef.current) throw new Error("请先创建或导入身份");
      if (!pgp.isUnlocked()) throw new Error("请先解锁私钥，才能修改房间节点配置");

      const existing = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!existing) throw new Error("未找到要编辑的房间节点");

      const normalizedUrl = normalizeRoomHttpUrl(patch.url, { allowInsecure: allowInsecureRoomUrls });
      const duplicate = roomEndpointsRef.current.find(
        (e) => e.id !== endpointId && e.mode === existing.mode && e.url === normalizedUrl,
      );
      if (duplicate) {
        throw new Error(`已有同类型的房间节点使用此地址（${duplicate.name}），请勿重复绑定`);
      }

      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      let health: RoomHealthInfo;
      try {
        health = await probeRoomEndpoint(normalizedUrl, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
      if (sessionEpochRef.current !== startEpoch || !identityRef.current || !pgp.isUnlocked()) {
        throw new Error("会话已锁定，修改房间节点操作已中止");
      }
      if (health.storageReady === false) {
        throw new Error("该房间服务端尚未配置持久化存储（如 Upstash Redis），请先完成服务端环境变量配置");
      }
      if (health.mode !== existing.mode) {
        throw new Error(
          `安全警告：目标地址房间模式为 ${health.mode}，与当前绑定模式 ${existing.mode} 不一致，已拒绝修改`,
        );
      }

      const nextSecret = patch.secret.trim();
      if (health.requiresSecret && !nextSecret) {
        throw new Error("该房间设置了加入口令，请填写房间口令");
      }

      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const nextName = patch.name?.trim() || existing.name || health.roomName;
      const transport = health.transports.includes("ws") ? "ws" : "http";
      const note = patch.note?.trim() ?? existing.pendingNote ?? "";

      // 安全不变量：DM 模式始终保留已有对端指纹固定，禁止通过编辑 URL/口令静默改绑到他人
      const boundContact =
        existing.mode === "dm" && existing.contactId !== null
          ? contactsRef.current.find((c) => c.id === existing.contactId)
          : undefined;
      const pinnedPeerFpr =
        existing.mode === "dm"
          ? existing.expectedPeerFpr ?? (boundContact?.fingerprint ? normalizeFpr(boundContact.fingerprint) : null)
          : existing.expectedPeerFpr ?? null;

      let pendingJoinOutcome: { pendingToken: string; note: string } | null = null;
      let joinedToken: string | null = null;
      if (existing.mode === "group" && health.joinApproval) {
        const joinCtrl = new AbortController();
        inFlightAbortersRef.current.add(joinCtrl);
        try {
          const outcome = await submitSignedRoomJoin(normalizedUrl, {
            identity: {
              getPgpPublicKey: () => identityRef.current?.publicKey ?? null,
              getBundle: () => {
                try {
                  return JSON.stringify(buildMyBundle());
                } catch {
                  return null;
                }
              },
              getFingerprint: () => identityRef.current?.fingerprint ?? null,
              canSign: () => pgp.isUnlocked(),
            },
            secret: nextSecret,
            note,
            roomScope: health.roomScope,
            fallbackRoomName: nextName,
            fetchImpl: roomFetch,
            allowInsecure: allowInsecureRoomUrls,
            signal: joinCtrl.signal,
          });
          if (sessionEpochRef.current !== startEpoch || !identityRef.current || !pgp.isUnlocked()) {
            throw new Error("会话已锁定，修改房间节点操作已中止");
          }
          if (outcome.kind === "pending") {
            pendingJoinOutcome = { pendingToken: outcome.pending.pendingToken, note: outcome.pending.note };
          } else {
            joinedToken = outcome.token;
          }
        } finally {
          inFlightAbortersRef.current.delete(joinCtrl);
        }
      }

      const guard = { startEpoch, writeToken: activeWriteTokenRef.current };
      const isEditAlive = () =>
        sessionEpochRef.current === guard.startEpoch &&
        activeWriteTokenRef.current === guard.writeToken &&
        unlockedRef.current &&
        Boolean(identityRef.current) &&
        pgp.isUnlocked();

      const endpointChanged = existing.url !== normalizedUrl || existing.secret !== nextSecret;
      let nextGroupId = existing.groupId;
      if (existing.mode === "group" && !pendingJoinOutcome && !nextGroupId) {
        let computed = stableGroupIdForRoomUrl(normalizedUrl);
        const colliding = roomEndpointsRef.current.find(
          (e) => e.id !== existing.id && e.mode === "group" && e.groupId === computed && e.url !== normalizedUrl,
        );
        if (colliding) {
          computed = `${computed}_${toHex(nobleSha256(new TextEncoder().encode(`case:${normalizedUrl}`))).slice(0, 8)}`;
        }
        nextGroupId = computed;
      }

      const updated: RoomEndpoint = {
        ...existing,
        url: normalizedUrl,
        secret: nextSecret,
        name: nextName,
        transport,
        groupId: nextGroupId,
        expectedPeerFpr: pinnedPeerFpr,
        limits: health.limits ?? existing.limits,
        approvalStatus: pendingJoinOutcome ? "pending" : null,
        approvalReason: null,
        pendingToken: pendingJoinOutcome
          ? pendingJoinOutcome.pendingToken
          : endpointChanged
            ? null
            : existing.pendingToken ?? null,
        pendingNote: pendingJoinOutcome
          ? pendingJoinOutcome.note || note || null
          : endpointChanged
            ? null
            : existing.pendingNote ?? null,
        revision: (existing.revision ?? 0) + 1,
        wasApproved: pendingJoinOutcome
          ? false
          : joinedToken
            ? true
            : existing.url === normalizedUrl
              ? existing.wasApproved
              : false,
      };

      // 先在暂存副本中加密 endpoints 与 session_tokens_v1；再进入串行写队列原子提交并回滚异常群记录
      const expectedExisting = { id: existing.id, url: existing.url, revision: existing.revision ?? 0 };
      const baselineJson = JSON.stringify(roomEndpointsRef.current);
      const nextList = roomEndpointsRef.current.map((e) => (e.id === updated.id ? updated : e));
      const stagedTokens = new Map(sessionTokensRef.current);
      stagedTokens.delete(roomTokenKey(existing.url, myFpr));
      stagedTokens.delete(roomTokenKey(normalizedUrl, myFpr));
      if (joinedToken) {
        stagedTokens.set(roomTokenKey(normalizedUrl, myFpr), joinedToken);
      }

      if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");
      const encEndpoints = await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify(nextList),
        "endpoints",
      );
      if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");
      const encTokens = await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify(Object.fromEntries(stagedTokens.entries())),
        "tokens",
      );
      if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");

      const committedEdit = await withEndpointWriteLock(async () => {
        if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");
        const cur = roomEndpointsRef.current.find((e) => e.id === expectedExisting.id);
        if (!cur || cur.url !== expectedExisting.url || (cur.revision ?? 0) !== expectedExisting.revision) {
          throw new Error("房间节点状态已发生变更，请刷新后重试");
        }
        let finalUpdated = updated;
        let finalList = nextList;
        let finalEncEndpoints = encEndpoints;
        let finalTokens = stagedTokens;
        let finalEncTokens = encTokens;
        if (JSON.stringify(roomEndpointsRef.current) !== baselineJson) {
          finalUpdated = { ...updated, revision: (cur.revision ?? 0) + 1 };
          finalList = roomEndpointsRef.current.map((e) => (e.id === finalUpdated.id ? finalUpdated : e));
          finalEncEndpoints = await pqSession.encryptLocalStringWithSession(
            null,
            JSON.stringify(finalList),
            "endpoints",
          );
          if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");
          finalTokens = new Map(sessionTokensRef.current);
          finalTokens.delete(roomTokenKey(existing.url, myFpr));
          finalTokens.delete(roomTokenKey(normalizedUrl, myFpr));
          if (joinedToken) {
            finalTokens.set(roomTokenKey(normalizedUrl, myFpr), joinedToken);
          }
          finalEncTokens = await pqSession.encryptLocalStringWithSession(
            null,
            JSON.stringify(Object.fromEntries(finalTokens.entries())),
            "tokens",
          );
          if (!isEditAlive()) throw new Error("会话已锁定，修改房间节点操作已中止");
        }

        let savedGroup: Group | null = null;
        let prevGroupMsgs: Message[] | null = null;
        let createdGroupId: string | null = null;
        let prevLocalGroup: Group | null = null;
        if (nextGroupId && !pendingJoinOutcome) {
          const localGroup = groupsRef.current.find((g) => g.id === nextGroupId);
          if (!localGroup) {
            savedGroup = await tauri.groupUpsert({
              id: nextGroupId,
              name: nextName,
              creator: myFpr,
              members: [myFpr],
              createdAt: existing.createdAt,
            });
            createdGroupId = savedGroup.id;
            if (!isEditAlive()) {
              await tauri.groupDelete(createdGroupId).catch(() => {});
              throw new Error("会话已锁定，修改房间节点操作已中止");
            }
            prevGroupMsgs = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesListByGroup(nextGroupId)));
            if (!isEditAlive()) {
              await tauri.groupDelete(createdGroupId).catch(() => {});
              throw new Error("会话已锁定，修改房间节点操作已中止");
            }
          } else if (nextName !== localGroup.name) {
            prevLocalGroup = localGroup;
            savedGroup = await tauri.groupUpsert({ ...localGroup, name: nextName });
            if (!isEditAlive()) {
              await tauri.groupUpsert(prevLocalGroup).catch(() => {});
              throw new Error("会话已锁定，修改房间节点操作已中止");
            }
          }
        }

        try {
          const ok = await commitSettingsEntriesAtomic(
            [
              { key: "roomEndpoints", value: finalEncEndpoints },
              { key: ENCRYPTED_TOKENS_KEY, value: finalEncTokens },
            ],
            isEditAlive,
          );
          if (!ok) {
            if (createdGroupId) await tauri.groupDelete(createdGroupId).catch(() => {});
            else if (prevLocalGroup) await tauri.groupUpsert(prevLocalGroup).catch(() => {});
            throw new Error("会话已锁定，修改房间节点操作已中止");
          }
        } catch (err) {
          if (createdGroupId) await tauri.groupDelete(createdGroupId).catch(() => {});
          else if (prevLocalGroup) await tauri.groupUpsert(prevLocalGroup).catch(() => {});
          throw err;
        }

        abortStatusPoll(finalUpdated.id);
        if (savedGroup) {
          const existingLocal = groupsRef.current.some((g) => g.id === savedGroup!.id);
          groupsRef.current = existingLocal
            ? groupsRef.current.map((g) => (g.id === savedGroup!.id ? savedGroup! : g))
            : [...groupsRef.current.filter((g) => g.id !== savedGroup!.id), savedGroup];
          setGroups(groupsRef.current);
          if (prevGroupMsgs !== null) {
            messagesRef.current = { ...messagesRef.current, [nextGroupId!]: prevGroupMsgs! };
            setMessages((m) => ({ ...m, [nextGroupId!]: prevGroupMsgs! }));
          }
        }
        roomEndpointsRef.current = finalList;
        setRoomEndpoints(finalList);
        sessionTokensRef.current = finalTokens;
        return finalUpdated;
      });

      if (
        !isEditAlive() ||
        roomEndpointsRef.current.find((e) => e.id === committedEdit.id)?.revision !== committedEdit.revision
      ) {
        return committedEdit;
      }

      endpointManagerRef.current?.disconnect(endpointId);
      getEndpointManager().connect(committedEdit);

      if (pendingJoinOutcome) {
        setView({ type: "room", endpointId: committedEdit.id });
        toast(`节点已更新，已向「${committedEdit.name}」提交入群申请`, "info");
      } else if (committedEdit.mode === "group" && committedEdit.groupId) {
        setView((v) =>
          v?.type === "room" && v.endpointId === committedEdit.id ? { type: "group", groupId: committedEdit.groupId! } : v,
        );
        toast(`已更新房间节点「${committedEdit.name}」并正在重连`, "success");
      } else {
        toast(`已更新房间节点「${committedEdit.name}」并正在重连`, "success");
      }
      return committedEdit;
    },
    [
      abortStatusPoll,
      allowInsecureRoomUrls,
      buildMyBundle,
      commitSettingsEntriesAtomic,
      decryptMessageRows,
      demoMode,
      getEndpointManager,
      roomFetch,
      toast,
      withEndpointWriteLock,
    ],
  );

  const checkRoomApprovalStatus = useCallback(
    async (endpointId: string): Promise<"pending" | "approved" | "rejected" | "expired"> => {
      const guard = { startEpoch: sessionEpochRef.current, writeToken: activeWriteTokenRef.current };
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep || !ep.pendingToken) return "expired";
      if (
        sessionEpochRef.current !== guard.startEpoch ||
        activeWriteTokenRef.current !== guard.writeToken ||
        !identityRef.current ||
        !pgp.isUnlocked()
      ) {
        return "pending";
      }

      const snapshot = {
        id: ep.id,
        url: ep.url,
        pendingToken: ep.pendingToken,
        revision: ep.revision ?? 0,
      };
      const pollKey = `${snapshot.id}|${snapshot.url}|${snapshot.pendingToken}|${snapshot.revision}`;
      const existingPoll = statusPollInFlightRef.current.get(endpointId);
      if (existingPoll) {
        if (existingPoll.key === pollKey) {
          return existingPoll.promise;
        }
        abortStatusPoll(endpointId);
      }

      const ctrl = new AbortController();
      statusPollAbortersRef.current.set(endpointId, ctrl);
      inFlightAbortersRef.current.add(ctrl);

      const isPollCurrent = () => {
        if (
          sessionEpochRef.current !== guard.startEpoch ||
          activeWriteTokenRef.current !== guard.writeToken ||
          !unlockedRef.current ||
          !identityRef.current ||
          !pgp.isUnlocked() ||
          ctrl.signal.aborted
        ) {
          return false;
        }
        const cur = roomEndpointsRef.current.find((e) => e.id === snapshot.id);
        if (!cur) return false;
        return (
          cur.url === snapshot.url &&
          (cur.pendingToken ?? null) === snapshot.pendingToken &&
          (cur.revision ?? 0) === snapshot.revision
        );
      };

      const commitExpired = async (): Promise<"pending" | "expired"> => {
        const res = await commitEndpointTransition({
          guard,
          endpointId: snapshot.id,
          expected: {
            url: snapshot.url,
            pendingToken: snapshot.pendingToken,
            revision: snapshot.revision,
          },
          signal: ctrl.signal,
          buildNext: (cur) => ({
            ...cur,
            approvalStatus: "expired",
            approvalReason: "入群申请已过期或已失效，请重新申请",
            pendingToken: null,
            revision: (cur.revision ?? 0) + 1,
          }),
        });
        if (!res.committed) return "pending";
        if (
          !isWriteGuardActive(guard) ||
          ctrl.signal.aborted ||
          roomEndpointsRef.current.find((e) => e.id === snapshot.id)?.revision !== res.endpoint.revision
        ) {
          return "expired";
        }
        getEndpointManager().connect(res.endpoint);
        return "expired";
      };

      let run!: Promise<"pending" | "approved" | "rejected" | "expired">;
      run = (async (): Promise<"pending" | "approved" | "rejected" | "expired"> => {
        try {
          let res: Awaited<ReturnType<typeof checkRoomJoinStatus>>;
          try {
            res = await checkRoomJoinStatus(snapshot.url, snapshot.pendingToken, roomFetch, {
              allowInsecure: allowInsecureRoomUrls,
              signal: ctrl.signal,
            });
          } catch (err) {
            if (!isPollCurrent()) return "pending";
            const code = (err as { code?: string }).code ?? "";
            const status = (err as { status?: number }).status;
            if (status === 401 || code === "bad_token" || code === "bad_pending_token") {
              return await commitExpired();
            }
            throw err;
          }
          if (!isPollCurrent()) {
            return "pending";
          }
          const latest = roomEndpointsRef.current.find((e) => e.id === snapshot.id);
          if (!latest) return "pending";
          if (res.status === "approved") {
            const approvedCommit = await withEndpointWriteLock(async () => {
              if (!isPollCurrent()) return null;
              const cur = roomEndpointsRef.current.find((e) => e.id === snapshot.id);
              if (!cur) return null;
              const myFpr = normalizeFpr(identityRef.current!.fingerprint);
              let groupId = cur.groupId ?? stableGroupIdForRoomUrl(cur.url);
              const colliding = roomEndpointsRef.current.find(
                (e) => e.id !== cur.id && e.mode === "group" && e.groupId === groupId && e.url !== cur.url,
              );
              if (colliding) {
                groupId = `${groupId}_${toHex(nobleSha256(new TextEncoder().encode(`case:${cur.url}`))).slice(0, 8)}`;
              }
              const updated: RoomEndpoint = {
                ...cur,
                groupId,
                approvalStatus: null,
                approvalReason: null,
                pendingToken: null,
                pendingNote: null,
                revision: (cur.revision ?? 0) + 1,
                wasApproved: true,
              };
              const finalList = roomEndpointsRef.current.map((e) => (e.id === updated.id ? updated : e));
              const finalEnc = await pqSession.encryptLocalStringWithSession(
                null,
                JSON.stringify(finalList),
                "endpoints",
              );
              if (!isPollCurrent()) return null;

              const prevLocalGroup = groupsRef.current.find((g) => g.id === groupId) ?? null;
              const savedGroup = await tauri.groupUpsert({
                id: groupId,
                name: cur.name || res.roomName || "加密群聊",
                creator: prevLocalGroup?.creator ?? myFpr,
                members: prevLocalGroup?.members?.length ? prevLocalGroup.members : [myFpr],
                createdAt: prevLocalGroup?.createdAt ?? cur.createdAt,
              });
              const rollbackGroup = async () => {
                if (!prevLocalGroup) {
                  await tauri.groupDelete(groupId).catch(() => {});
                } else {
                  await tauri.groupUpsert(prevLocalGroup).catch(() => {});
                }
              };
              if (!isPollCurrent()) {
                await rollbackGroup();
                return null;
              }
              let prevMsgs: Message[];
              try {
                prevMsgs = sortMessagesChronologically(await decryptMessageRows(await tauri.messagesListByGroup(groupId)));
              } catch (err) {
                await rollbackGroup();
                throw err;
              }
              if (!isPollCurrent()) {
                await rollbackGroup();
                return null;
              }
              let committed = false;
              try {
                committed = await commitSettingsEntriesAtomic(
                  [{ key: "roomEndpoints", value: finalEnc }],
                  isPollCurrent,
                );
              } catch (err) {
                await rollbackGroup();
                throw err;
              }
              if (!committed) {
                await rollbackGroup();
                return null;
              }
              roomEndpointsRef.current = finalList;
              setRoomEndpoints(finalList);
              groupsRef.current = [...groupsRef.current.filter((x) => x.id !== savedGroup.id), savedGroup];
              setGroups(groupsRef.current);
              messagesRef.current = { ...messagesRef.current, [groupId]: prevMsgs };
              setMessages((m) => ({ ...m, [groupId]: prevMsgs }));
              return { endpoint: updated, groupId };
            });
            if (!approvedCommit) return "pending";
            if (
              !isWriteGuardActive(guard) ||
              ctrl.signal.aborted ||
              roomEndpointsRef.current.find((e) => e.id === snapshot.id)?.revision !== approvedCommit.endpoint.revision
            ) {
              return "pending";
            }
            getEndpointManager().connect(approvedCommit.endpoint, { preferAuth: true });
            setView({ type: "group", groupId: approvedCommit.groupId });
            toast(`入群申请已通过，欢迎加入「${approvedCommit.endpoint.name}」`, "success");
          } else if (res.status === "rejected") {
            const committedRes = await commitEndpointTransition({
              guard,
              endpointId: snapshot.id,
              expected: {
                url: snapshot.url,
                pendingToken: snapshot.pendingToken,
                revision: snapshot.revision,
              },
              signal: ctrl.signal,
              buildNext: (cur) => ({
                ...cur,
                approvalStatus: "rejected",
                approvalReason: res.reason ?? null,
                revision: (cur.revision ?? 0) + 1,
              }),
            });
            if (!committedRes.committed) return "pending";
            if (
              !isWriteGuardActive(guard) ||
              ctrl.signal.aborted ||
              roomEndpointsRef.current.find((e) => e.id === snapshot.id)?.revision !== committedRes.endpoint.revision
            ) {
              return "pending";
            }
            getEndpointManager().connect(committedRes.endpoint);
          } else if (res.status === "expired") {
            return await commitExpired();
          }
          return res.status;
        } finally {
          inFlightAbortersRef.current.delete(ctrl);
          if (statusPollAbortersRef.current.get(endpointId) === ctrl) {
            statusPollAbortersRef.current.delete(endpointId);
          }
          if (statusPollInFlightRef.current.get(endpointId)?.promise === run) {
            statusPollInFlightRef.current.delete(endpointId);
          }
        }
      })();

      statusPollInFlightRef.current.set(endpointId, { key: pollKey, promise: run });
      return run;
    },
    [abortStatusPoll, allowInsecureRoomUrls, commitEndpointTransition, commitSettingsEntriesAtomic, decryptMessageRows, getEndpointManager, isWriteGuardActive, roomFetch, toast, withEndpointWriteLock],
  );

  const cancelPendingRoomJoin = useCallback(
    async (endpointId: string) => {
      const guard = { startEpoch: sessionEpochRef.current, writeToken: activeWriteTokenRef.current };
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep) return;
      const snapshot = {
        id: ep.id,
        url: ep.url,
        pendingToken: ep.pendingToken ?? null,
        revision: ep.revision ?? 0,
      };
      const isCancelCurrent = () => {
        if (
          sessionEpochRef.current !== guard.startEpoch ||
          activeWriteTokenRef.current !== guard.writeToken ||
          !unlockedRef.current ||
          !identityRef.current ||
          !pgp.isUnlocked()
        ) {
          return false;
        }
        const cur = roomEndpointsRef.current.find((e) => e.id === snapshot.id);
        return (
          Boolean(cur) &&
          cur!.url === snapshot.url &&
          (cur!.pendingToken ?? null) === snapshot.pendingToken &&
          (cur!.revision ?? 0) === snapshot.revision
        );
      };
      if (!isCancelCurrent()) return;

      abortStatusPoll(endpointId);

      if (snapshot.pendingToken) {
        const ctrl = new AbortController();
        inFlightAbortersRef.current.add(ctrl);
        try {
          await cancelRoomJoin(snapshot.url, snapshot.pendingToken, roomFetch, {
            allowInsecure: allowInsecureRoomUrls,
            signal: ctrl.signal,
          });
        } catch (err) {
          if (!isCancelCurrent()) return;
          const code = (err as { code?: string }).code ?? "";
          if (code === "already_approved") {
            toast("入群申请已获批准，正在切换为已加入状态；如需离开请使用「退出房间」", "info");
            await checkRoomApprovalStatus(endpointId).catch(() => {});
            throw err;
          }
          if (code === "already_rejected") {
            await checkRoomApprovalStatus(endpointId).catch(() => {});
            throw err;
          }
          // 网络或 5xx 失败时严禁吞错删除本地记录与令牌；保留状态供用户重试或显式仅移除本地记录
          const msg = err instanceof Error ? err.message : String(err);
          throw new Error(`撤回申请失败（已保留本机记录与申请令牌）：${msg}`);
        } finally {
          inFlightAbortersRef.current.delete(ctrl);
        }
      }
      if (!isCancelCurrent()) return;
      endpointManagerRef.current?.disconnect(endpointId);
      const committed = await persistRoomEndpoints(
        roomEndpointsRef.current.filter((e) => e.id !== endpointId),
        guard,
        {
          expectedEndpoint: snapshot,
          rebuildFromCurrent: (curList) => curList.filter((e) => e.id !== endpointId),
        },
      );
      if (!committed || !isWriteGuardActive(guard)) return;
      setRoomRuntimes((prev) => {
        const { [endpointId]: _removed, ...rest } = prev;
        return rest;
      });
      setView((v) => (v?.type === "room" && v.endpointId === endpointId ? null : v));
      toast(`已撤回对「${ep.name}」的入群申请`, "info");
    },
    [abortStatusPoll, allowInsecureRoomUrls, checkRoomApprovalStatus, isWriteGuardActive, persistRoomEndpoints, roomFetch, toast],
  );

  const tokenForEndpoint = useCallback((endpointId: string): { ep: RoomEndpoint; token: string } => {
    const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
    const fpr = identityRef.current?.fingerprint;
    if (!ep || !fpr || !pgp.isUnlocked()) throw new Error("请先解锁私钥并连接到群聊房间");
    const token = sessionTokensRef.current.get(roomTokenKey(ep.url, fpr));
    if (!token) throw new Error("当前会话令牌缺失，请等待房间连接完成后重试");
    return { ep, token };
  }, []);

  const fetchPendingJoins = useCallback(
    async (endpointId: string): Promise<PendingJoinSummary[]> => {
      const startEpoch = sessionEpochRef.current;
      const isAlive = () =>
        sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
      const { ep, token } = tokenForEndpoint(endpointId);
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        const res = await listPendingJoins(ep.url, token, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
        if (!isAlive()) return [];
        setRoomRuntimes((prev) => {
          const cur = prev[endpointId];
          if (!cur) return prev;
          return { ...prev, [endpointId]: { ...cur, pendingJoins: res.pending, pendingJoinCount: res.total } };
        });
        return res.pending;
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch, tokenForEndpoint],
  );

  const approveRoomJoin = useCallback(
    async (endpointId: string, targetFpr: string, expectedRequestedAt?: number) => {
      const startEpoch = sessionEpochRef.current;
      const isAlive = () =>
        sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
      const { ep, token } = tokenForEndpoint(endpointId);
      const resolvedRequestedAt =
        expectedRequestedAt ??
        roomRuntimesRef.current[endpointId]?.pendingJoins?.find(
          (p) => normalizeFpr(p.fingerprint) === normalizeFpr(targetFpr),
        )?.requestedAt;
      if (typeof resolvedRequestedAt !== "number" || !Number.isSafeInteger(resolvedRequestedAt) || resolvedRequestedAt <= 0) {
        throw new Error("缺少有效的申请版本，请刷新待审批列表后重试");
      }
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        const res = await approvePendingJoin(ep.url, token, targetFpr, resolvedRequestedAt, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
        if (!isAlive()) return;
        setRoomRuntimes((prev) => {
          const cur = prev[endpointId];
          if (!cur) return prev;
          return {
            ...prev,
            [endpointId]: {
              ...cur,
              pendingJoinCount: res.pendingJoinCount,
              pendingJoins: (cur.pendingJoins ?? []).filter((p) => p.fingerprint !== targetFpr),
            },
          };
        });
        toast("已同意入群申请", "success");
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch, toast, tokenForEndpoint],
  );

  const rejectRoomJoin = useCallback(
    async (endpointId: string, targetFpr: string, reason?: string, expectedRequestedAt?: number) => {
      const startEpoch = sessionEpochRef.current;
      const isAlive = () =>
        sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
      const { ep, token } = tokenForEndpoint(endpointId);
      const resolvedRequestedAt =
        expectedRequestedAt ??
        roomRuntimesRef.current[endpointId]?.pendingJoins?.find(
          (p) => normalizeFpr(p.fingerprint) === normalizeFpr(targetFpr),
        )?.requestedAt;
      if (typeof resolvedRequestedAt !== "number" || !Number.isSafeInteger(resolvedRequestedAt) || resolvedRequestedAt <= 0) {
        throw new Error("缺少有效的申请版本，请刷新待审批列表后重试");
      }
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        const res = await rejectPendingJoin(ep.url, token, targetFpr, reason, resolvedRequestedAt, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
        if (!isAlive()) return;
        setRoomRuntimes((prev) => {
          const cur = prev[endpointId];
          if (!cur) return prev;
          return {
            ...prev,
            [endpointId]: {
              ...cur,
              pendingJoinCount: res.pendingJoinCount,
              pendingJoins: (cur.pendingJoins ?? []).filter((p) => p.fingerprint !== targetFpr),
            },
          };
        });
        toast("已拒绝入群申请", "info");
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch, toast, tokenForEndpoint],
  );

  const kickRoomMemberAction = useCallback(
    async (endpointId: string, targetFpr: string) => {
      const startEpoch = sessionEpochRef.current;
      const isAlive = () =>
        sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
      const { ep, token } = tokenForEndpoint(endpointId);
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        await kickRoomMember(ep.url, token, targetFpr, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
        if (!isAlive()) return;
        const normTarget = normalizeFpr(targetFpr);
        setRoomRuntimes((prev) => {
          const cur = prev[endpointId];
          if (!cur) return prev;
          return {
            ...prev,
            [endpointId]: {
              ...cur,
              members: cur.members.filter((m) => normalizeFpr(m.fingerprint) !== normTarget),
              onlineFprs: cur.onlineFprs.filter((f) => normalizeFpr(f) !== normTarget),
            },
          };
        });
        // 立即从本地群成员列表剔除被踢成员，杜绝 HTTP 轮询间隙内继续向其公钥封包
        if (ep.groupId) {
          const localGroup = groupsRef.current.find((g) => g.id === ep.groupId);
          if (localGroup && localGroup.members.some((f) => normalizeFpr(f) === normTarget)) {
            const nextGroup: Group = {
              ...localGroup,
              members: localGroup.members.filter((f) => normalizeFpr(f) !== normTarget),
            };
            const saved = await tauri.groupUpsert(nextGroup);
            if (!isAlive()) return;
            groupsRef.current = groupsRef.current.map((g) => (g.id === saved.id ? saved : g));
            setGroups(groupsRef.current);
          }
        }
        toast("已将该成员移出群聊", "success");
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch, toast, tokenForEndpoint],
  );

  const setRoomMemberRoleAction = useCallback(
    async (endpointId: string, targetFpr: string, role: "admin" | "member") => {
      const startEpoch = sessionEpochRef.current;
      const isAlive = () =>
        sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
      const { ep, token } = tokenForEndpoint(endpointId);
      const ctrl = new AbortController();
      inFlightAbortersRef.current.add(ctrl);
      try {
        await setRoomMemberRole(ep.url, token, targetFpr, role, roomFetch, {
          allowInsecure: allowInsecureRoomUrls,
          signal: ctrl.signal,
        });
        if (!isAlive()) return;
        setRoomRuntimes((prev) => {
          const cur = prev[endpointId];
          if (!cur) return prev;
          return {
            ...prev,
            [endpointId]: {
              ...cur,
              members: cur.members.map((m) => (m.fingerprint === targetFpr ? { ...m, role } : m)),
            },
          };
        });
        toast(role === "admin" ? "已设为群管理员" : "已取消管理员身份", "success");
      } finally {
        inFlightAbortersRef.current.delete(ctrl);
      }
    },
    [allowInsecureRoomUrls, roomFetch, toast, tokenForEndpoint],
  );

  const removeRoomEndpoint = useCallback(
    async (endpointId: string, opts?: boolean | RemoveRoomOptions) => {
      const guard: SessionWriteGuard = {
        startEpoch: sessionEpochRef.current,
        writeToken: activeWriteTokenRef.current,
      };
      if (!isWriteGuardActive(guard)) return;
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep) return;
      // P1-02: 移除独立房间端点前必须同步持久化保留历史绑定指纹/群 ID（失败则中止移除），确保重启后历史同步仍排除该房间上下文
      if (ep.mode === "dm") {
        const dmFprs = new Set<string>();
        if (ep.expectedPeerFpr && normalizeFpr(ep.expectedPeerFpr)) {
          dmFprs.add(normalizeFpr(ep.expectedPeerFpr));
        }
        if (ep.contactId !== null) {
          const boundContact = contactsRef.current.find((c) => c.id === ep.contactId);
          if (boundContact?.fingerprint && normalizeFpr(boundContact.fingerprint)) {
            dmFprs.add(normalizeFpr(boundContact.fingerprint));
          }
        }
        for (const f of dmFprs) {
          const savedOk = await recordRoomBoundDmFpr(f, {
            startEpoch: guard.startEpoch,
            writeToken: guard.writeToken,
          });
          if (!savedOk || !isWriteGuardActive(guard)) {
            throw new Error("无法持久化保存独立房间历史隔离标记，已中止移除端点");
          }
        }
      } else if (ep.mode === "group" && ep.groupId) {
        const savedOk = await recordRoomBoundGroupId(ep.groupId, {
          startEpoch: guard.startEpoch,
          writeToken: guard.writeToken,
        });
        if (!savedOk || !isWriteGuardActive(guard)) {
          throw new Error("无法持久化保存独立房间群组隔离标记，已中止移除端点");
        }
      }
      const expected = { id: ep.id, url: ep.url, revision: ep.revision ?? 0 };
      abortStatusPoll(endpointId);
      const leaveServer = typeof opts === "boolean" ? opts : Boolean(opts?.leaveServer);
      const deleteHistory = typeof opts === "boolean" ? false : Boolean(opts?.deleteHistory);

      const mgr = endpointManagerRef.current;
      if (leaveServer) {
        if (!mgr) {
          throw new Error("未连接到房间节点，无法确认服务端退出；请先重连或选择「仅移除本机」");
        }
        // P1-9: 必须等待服务端确认退房；若失败则抛出错误，不破坏本地绑定与历史
        await mgr.leaveAndDisconnect(endpointId);
      } else {
        mgr?.disconnect(endpointId);
      }
      if (!isWriteGuardActive(guard)) return;

      const nextList = roomEndpointsRef.current.filter((e) => e.id !== endpointId);
      const committed = await persistRoomEndpoints(nextList, guard, {
        expectedEndpoint: expected,
        rebuildFromCurrent: (curList) => curList.filter((e) => e.id !== endpointId),
      });
      if (!committed || !isWriteGuardActive(guard)) return;
      setRoomRuntimes((prev) => {
        const { [endpointId]: _removed, ...rest } = prev;
        return rest;
      });

      if (ep.groupId && deleteHistory) {
        const { deleted } = await deleteGroupWithTombstones(ep.groupId, {
          isGuardActive: () => isWriteGuardActive(guard),
          startEpoch: guard.startEpoch,
          wsEpoch: workspaceEpochRef.current || undefined,
          writeToken: guard.writeToken,
        });
        if (!deleted || !isWriteGuardActive(guard)) return;
      }

      setView((v) => {
        if (v?.type === "room" && v.endpointId === endpointId) return null;
        if (ep.groupId && (leaveServer || deleteHistory) && v?.type === "group" && v.groupId === ep.groupId) {
          return null;
        }
        return v;
      });
      toast(
        leaveServer
          ? deleteHistory
            ? `已退出房间「${ep.name}」并删除本地记录`
            : `已退出服务端房间「${ep.name}」（本地历史已保留）`
          : `已仅从本机移除房间节点「${ep.name}」`,
        "info",
      );
    },
    [abortStatusPoll, deleteGroupWithTombstones, isWriteGuardActive, persistRoomEndpoints, recordRoomBoundDmFpr, recordRoomBoundGroupId, toast],
  );

  const reconnectRoomEndpoint = useCallback(
    (endpointId: string) => {
      const ep = roomEndpointsRef.current.find((e) => e.id === endpointId);
      if (!ep) return;
      if (!identityRef.current || !pgp.isUnlocked()) {
        toast("请先解锁私钥再重连房间", "error");
        return;
      }
      getEndpointManager().connect(ep);
    },
    [getEndpointManager, toast],
  );

  const endpointsForContact = useCallback(
    (contactId: number) => roomEndpoints.filter((e) => e.mode === "dm" && e.contactId === contactId),
    [roomEndpoints],
  );

  const endpointForContact = useCallback(
    (contactId: number, preferredEndpointId?: string) => {
      const candidates = roomEndpoints.filter((e) => e.mode === "dm" && e.contactId === contactId);
      if (candidates.length === 0) return undefined;
      if (preferredEndpointId) {
        const exact = candidates.find((e) => e.id === preferredEndpointId);
        if (exact) return exact;
      }
      // P1-10: 多 DM 线路时优先挑选当前在线线路，其次最新接入线路
      const online = candidates.find((e) => roomRuntimes[e.id]?.status === "online");
      return online ?? candidates[candidates.length - 1];
    },
    [roomEndpoints, roomRuntimes],
  );

  const endpointForGroup = useCallback(
    (groupId: string) => roomEndpoints.find((e) => e.mode === "group" && e.groupId === groupId),
    [roomEndpoints],
  );

  useEffect(() => {
    return () => {
      clearStartupTimers();
      clearPendingAcks();
      clearPendingRelayMessages();
      clearSyncRuntimeBuffers();
      relayClientRef.current?.disconnect();
      endpointManagerRef.current?.disconnectAll();
      if (presenceTimerRef.current) {
        clearInterval(presenceTimerRef.current);
        presenceTimerRef.current = null;
      }
    };
  }, [clearPendingAcks, clearPendingRelayMessages, clearStartupTimers]);

  // ---------- 启动加载（零预加载安全门禁：有口令时解锁前绝不读取身份 PII、业务数据或联网） ----------

  const retryInit = useCallback(() => {
    void (async () => {
      try {
        if (typeof localStorage !== "undefined") {
          const pendingKey = scopedProfileLsKey(PENDING_WIPE_RETRY_KEY, activeProfileIdRef.current);
          const pending = localStorage.getItem(pendingKey);
          if (pending) {
            setInitState("loading");
            setInitError(null);
            const rec = parsePendingWipeRetry(pending);
            // NEW3-P0-02 & NEW5-P0-03: 重试前必须先校验当前工作区门禁代次与身份指纹，防止残留清理标记误删其他窗口或后续新建的身份！
            const currentGate = await fetchGateStatus();
            if (currentGate.exists && !rec.targetEpoch && !rec.targetFingerprint) {
              // NEW5-P0-03: 已有身份工作区遇到旧版未绑定目标的残留清理标记时，严禁套用当前代次执行自动清理；
              // 保留错误恢复态并由用户通过非破坏性操作跳过该旧标记重新打开当前身份。
              setPendingWipeUnbound(true);
              setInitError(
                "检测到旧版未绑定目标代次或指纹的残留清理标记，为防止误删当前已有身份已拒绝自动清理。请点击「忽略旧清理标记并继续打开」恢复进入当前身份。",
              );
              setInitState("error");
              setReady(true);
              return;
            }
            setPendingWipeUnbound(false);
            if (
              currentGate.exists &&
              rec.targetEpoch &&
              currentGate.workspaceEpoch &&
              currentGate.workspaceEpoch !== rec.targetEpoch
            ) {
              localStorage.removeItem(pendingKey);
              toast("检测到本地工作区已更新，已跳过过期清理重试", "info");
            } else {
              let sameIdentity = true;
              if (currentGate.exists && rec.targetFingerprint) {
                // NEW3-P0-02: 身份读取失败或为空时绝不视作“无法区分而放行清理”，必须中止并报错留在恢复页
                const curId = await tauri.identityGet();
                if (!curId) {
                  throw new Error("无法核验当前身份指纹，已中止清理重试");
                }
                if (normalizeFpr(curId.fingerprint) !== rec.targetFingerprint) {
                  sameIdentity = false;
                }
              }
              if (!sameIdentity) {
                localStorage.removeItem(pendingKey);
                toast("检测到当前身份已变更，已跳过过期清理重试", "info");
              } else {
                // NEW3-P0-02 & P0-07: 所有重试清理一律携带明确目标守卫——有身份必须带非空 workspaceEpoch，空库必须带 "__EMPTY__" 守卫，绝不调用无守卫清理！
                const shredEpoch = currentGate.exists
                  ? rec.targetEpoch || currentGate.workspaceEpoch
                  : EMPTY_WORKSPACE_SHRED_EPOCH;
                if (!shredEpoch) {
                  throw new Error("当前工作区缺少可校验代次，已拒绝执行无守卫清理");
                }
                const tokenRes = clearAllStoredTokens(activeProfileIdRef.current);
                const errs: string[] = [];
                if (!tokenRes.ok && tokenRes.error) errs.push(`令牌清理异常: ${tokenRes.error}`);
                let epochChanged = false;
                try {
                  await tauri.secureShredAll(shredEpoch);
                } catch (e1) {
                  const msg1 = e1 instanceof Error ? e1.message : String(e1);
                  if (/会话中发生变更|epoch|代次/i.test(msg1)) {
                    epochChanged = true;
                  } else if (/unknown|unsupported|未实现|未知/i.test(msg1)) {
                    try {
                      await tauri.wipeAll(shredEpoch);
                    } catch (e2) {
                      errs.push(`回退清空异常: ${e2 instanceof Error ? e2.message : String(e2)}`);
                    }
                  } else {
                    errs.push(`安全清理异常: ${msg1}`);
                  }
                }
                if (epochChanged) {
                  localStorage.removeItem(pendingKey);
                  toast("身份状态已在其他会话更新，已取消过期清理重试", "info");
                } else if (errs.length > 0) {
                  const errMsg = `数据清理重试仍未通过校验（请检查磁盘权限后重试）：${errs.join("；")}`;
                  localStorage.setItem(
                    pendingKey,
                    JSON.stringify({
                      message: errMsg,
                      targetEpoch: rec.targetEpoch || currentGate.workspaceEpoch || undefined,
                      targetFingerprint: rec.targetFingerprint,
                    } satisfies PendingWipeRetryRecord),
                  );
                  setInitError(errMsg);
                  setInitState("error");
                  setReady(true);
                  return;
                } else {
                  localStorage.removeItem(pendingKey);
                }
              }
            }
          }
        }
      } catch (err) {
        setInitError(err instanceof Error ? err.message : String(err));
        setInitState("error");
        setReady(true);
        return;
      }
      setPendingWipeUnbound(false);
      setInitState("loading");
      setInitError(null);
      setReady(false);
      setInitSeq((n) => n + 1);
    })();
  }, [fetchGateStatus, toast]);

  const dismissStalePendingWipe = useCallback(() => {
    try {
      if (typeof localStorage !== "undefined") {
        const pendingKey = scopedProfileLsKey(PENDING_WIPE_RETRY_KEY, activeProfileIdRef.current);
        const pending = localStorage.getItem(pendingKey);
        if (pending) {
          const rec = parsePendingWipeRetry(pending);
          // 仅允许非破坏性跳过未绑定目标代次与指纹的旧版残留标记
          if (!rec.targetEpoch && !rec.targetFingerprint) {
            localStorage.removeItem(pendingKey);
          }
        }
      }
    } catch {
      // 忽略无 localStorage 环境
    }
    setPendingWipeUnbound(false);
    setInitState("loading");
    setInitError(null);
    setReady(false);
    setInitSeq((n) => n + 1);
  }, []);

  /**
   * 解锁后准备全量工作区数据并执行可中断、可重入、O(1) 恒定内存的升级迁移（P1-05, NEW-P0-01, NEW2-P1-03, NEW-P0-04, P0-10）：
   * - 先收集全部会话的附件所有权索引（包含多条消息共用同一旧槽的场景），避免删旧槽导致其他消息失联
   * - 采用单遍流式读取/校验/PGA2 加密写片（恒定 ~192 KiB 内存），支持 0 字节空件生成认证终帧
   * - 仅在复读验证通过且所有引用消息全部更新成功后才删除旧槽；任何失败保留原件并累计 migrationWarnings
   * - 仅在 file_transfer_list 可信返回后才执行孤儿清理，读取失败或单条日志解密失败一律保留磁盘分片
   */
  const prepareUnlockedWorkspace = useCallback(
    async (
      pqHandle: pqSession.LocalPqHandle | null,
      wsEpoch: string,
      startEpoch: number,
      assertNotCancelled?: () => void,
    ) => {
      const ensureStillActive = () => {
        if (assertNotCancelled) {
          assertNotCancelled();
        }
        if (sessionEpochRef.current !== startEpoch) {
          throw new UnlockCancelledError("解锁过程中会话已被锁定，工作区加载已中止");
        }
      };
      const [
        blockSize,
        autoLockRaw,
        lockOnBlurRaw,
        autoCheckUpdatesRaw,
        ignoredUpdateVersion,
        savedRelayUrl,
        savedRelaySecretEnc,
        savedRelayVisibilityEnc,
        cs,
        gs,
        certsRaw,
        revsRaw,
        savedEndpointsRaw,
        completedChunkKeysRaw,
        savedDeviceIdRaw,
        savedDeviceNameRaw,
        syncSmallImagesRaw,
        roomBoundDmFprsRaw,
        roomBoundGroupIdsRaw,
        contactSyncClockRaw,
        unverifiedImportedGroupsRaw,
        contactIdRemapRaw,
        syncImgTombstonesRaw,
        readWatermarksRaw,
        readReceiptWatermarksRaw,
        readReceiptsRaw,
        desktopNotificationsRaw,
        updateDownloadModeRaw,
        compressImagesRaw,
        useRelayBlobBypassRaw,
        autoRotatePrekeyDaysRaw,
        prekeyGraceDaysRaw,
        padSealedMessagesRaw,
        prekeyLastRotatedRaw,
        pushWebhookEncRaw,
        pendingAttachmentDeliveriesRaw,
        pendingAttachmentDeletionsRaw,
      ] = await Promise.all([
        tauri.settingsGet("blockSize"),
        tauri.settingsGet("autoLockMins"),
        tauri.settingsGet("lockOnBlur"),
        tauri.settingsGet("autoCheckUpdates"),
        tauri.settingsGet("ignoredUpdateVersion"),
        tauri.settingsGet("relayUrl"),
        tauri.settingsGet("relaySecretEnc"),
        tauri.settingsGet(RELAY_VISIBILITY_SETTING),
        tauri.contactsList(),
        tauri.groupsList(),
        tauri.settingsGet("myCerts"),
        tauri.settingsGet("myRevocations"),
        tauri.settingsGet("roomEndpoints"),
        tauri.settingsGet(COMPLETED_CHUNK_KEYS_SETTING),
        tauri.settingsGet(DEVICE_ID_SETTING),
        tauri.settingsGet(DEVICE_NAME_SETTING),
        tauri.settingsGet(SYNC_SMALL_IMAGES_SETTING),
        tauri.settingsGet(ROOM_BOUND_DM_FPRS_SETTING),
        tauri.settingsGet(ROOM_BOUND_GROUP_IDS_SETTING),
        tauri.settingsGet(CONTACT_SYNC_CLOCK_SETTING),
        tauri.settingsGet(UNVERIFIED_IMPORTED_GROUPS_SETTING),
        tauri.settingsGet("pigeon_contact_id_remap_v1"),
        tauri.settingsGet(SYNC_IMG_TOMBSTONES_SETTING),
        tauri.settingsGet(READ_WATERMARKS_SETTING),
        tauri.settingsGet(READ_RECEIPT_WATERMARKS_SETTING),
        tauri.settingsGet(READ_RECEIPTS_SETTING),
        tauri.settingsGet(DESKTOP_NOTIFICATIONS_SETTING),
        tauri.settingsGet(UPDATE_DOWNLOAD_MODE_SETTING),
        tauri.settingsGet(COMPRESS_IMAGES_SETTING),
        tauri.settingsGet(USE_RELAY_BLOB_BYPASS_SETTING),
        tauri.settingsGet(AUTO_ROTATE_PREKEY_DAYS_SETTING),
        tauri.settingsGet(PREKEY_GRACE_DAYS_SETTING),
        tauri.settingsGet(PAD_SEALED_MESSAGES_SETTING),
        tauri.settingsGet(PREKEY_LAST_ROTATED_SETTING),
        tauri.settingsGet(PUSH_WEBHOOK_SETTING),
        tauri.settingsGet(PENDING_ATTACHMENT_DELIVERIES_SETTING),
        tauri.settingsGet(PENDING_ATTACHMENT_DELETIONS_SETTING),
      ]);
      ensureStillActive();
      const loadedDeviceId = isValidDeviceId(savedDeviceIdRaw) ? savedDeviceIdRaw : generateDeviceId();
      const loadedDeviceName = sanitizeDeviceName(savedDeviceNameRaw) || defaultDeviceName();
      if (!isValidDeviceId(savedDeviceIdRaw)) {
        await tauri.settingsSet(DEVICE_ID_SETTING, loadedDeviceId).catch(() => {});
      }
      if (!sanitizeDeviceName(savedDeviceNameRaw)) {
        await tauri.settingsSet(DEVICE_NAME_SETTING, loadedDeviceName).catch(() => {});
      }
      ensureStillActive();
      let nextRelay = (savedRelayUrl ?? "").trim();
      let nextRelaySecret = "";
      let nextRelayVisibilityMap = new Map<string, boolean>();
      if (savedRelayVisibilityEnc) {
        try {
          const plainVis = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            savedRelayVisibilityEnc,
            "relay-visibility",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          nextRelayVisibilityMap = parseRelayVisibilityMap(plainVis);
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          nextRelayVisibilityMap = new Map<string, boolean>();
        }
      }
      let nextRelayRecordHidden: boolean | undefined;
      if (savedRelaySecretEnc) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            savedRelaySecretEnc,
            "relay-secret",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          const parsedRec = parseRelaySecretRecord(plain);
          if (parsedRec) {
            if (!nextRelay) {
              nextRelay = parsedRec.url;
              nextRelaySecret = parsedRec.secret;
              nextRelayRecordHidden = parsedRec.hidden;
            } else {
              nextRelaySecret = decodeRelaySecretRecord(plain, nextRelay);
              try {
                if (parsedRec.url === normalizeRelayUrl(nextRelay, { allowInsecure: true })) {
                  nextRelayRecordHidden = parsedRec.hidden;
                }
              } catch {
                // 忽略异常 URL
              }
            }
          } else {
            nextRelaySecret = "";
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          nextRelaySecret = "";
        }
      }
      let nextRelayHidden = false;
      if (nextRelay) {
        try {
          const canonicalNext = normalizeRelayUrl(nextRelay, { allowInsecure: true });
          const fromMap = nextRelayVisibilityMap.get(canonicalNext);
          if (typeof fromMap === "boolean") {
            nextRelayHidden = fromMap;
          } else if (typeof nextRelayRecordHidden === "boolean") {
            nextRelayHidden = nextRelayRecordHidden;
            nextRelayVisibilityMap.set(canonicalNext, nextRelayRecordHidden);
          }
        } catch {
          nextRelayHidden = false;
        }
      }
      const nextCompletedChunkKeys = new Set<string>();
      if (completedChunkKeysRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(pqHandle, completedChunkKeysRaw, "completed-chunks", {
            allowLegacyPlaintext: true,
          });
          ensureStillActive();
          const arr = JSON.parse(plain);
          if (Array.isArray(arr)) {
            for (const x of arr) {
              if (typeof x === "string" && x) nextCompletedChunkKeys.add(x);
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          // 忽略损坏的已终验分片摘要索引
        }
      }
      await hydrateSessionTokens(pqHandle, ensureStillActive);
      ensureStillActive();

      let loadedPushWebhookUrl = "";
      let loadedPushWebhookKind: PushWebhookKind = "bark";
      let loadedPushWebhookSyncedRelayUrl = "";
      if (pushWebhookEncRaw) {
        try {
          const plainPush = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            pushWebhookEncRaw,
            "push-webhook",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          const parsedPush = JSON.parse(plainPush) as { url?: unknown; kind?: unknown; syncedRelayUrl?: unknown };
          if (typeof parsedPush?.url === "string") {
            const checkedPush = validatePushWebhookUrlClient(parsedPush.url);
            if (checkedPush.ok) {
              loadedPushWebhookUrl = checkedPush.normalizedUrl;
            }
          }
          if (
            parsedPush?.kind === "bark" ||
            parsedPush?.kind === "ntfy" ||
            parsedPush?.kind === "unifiedpush" ||
            parsedPush?.kind === "webhook"
          ) {
            loadedPushWebhookKind = parsedPush.kind;
          }
          if (typeof parsedPush?.syncedRelayUrl === "string" && parsedPush.syncedRelayUrl.trim()) {
            loadedPushWebhookSyncedRelayUrl = parsedPush.syncedRelayUrl.trim();
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          loadedPushWebhookUrl = "";
          loadedPushWebhookKind = "bark";
          loadedPushWebhookSyncedRelayUrl = "";
        }
      }

      const parsedAutoRotateDays =
        autoRotatePrekeyDaysRaw === null
          ? 7
          : Math.min(30, Math.max(0, Math.floor(Number(autoRotatePrekeyDaysRaw) || 0)));
      const parsedPrekeyGraceDays =
        prekeyGraceDaysRaw === null
          ? 14
          : Math.min(30, Math.max(1, Math.floor(Number(prekeyGraceDaysRaw) || 14)));
      const kemCreatedTs =
        pqHandle?.meta.kemCreatedAt ||
        pqMetaRef.current?.kemCreatedAt ||
        pqHandle?.meta.createdAt ||
        pqMetaRef.current?.createdAt ||
        Date.now();
      const loadedSettingTs =
        prekeyLastRotatedRaw && Number.isFinite(Number(prekeyLastRotatedRaw)) && Number(prekeyLastRotatedRaw) > 0
          ? Math.floor(Number(prekeyLastRotatedRaw))
          : 0;
      const loadedPrekeyLastRotatedAt = Math.max(loadedSettingTs, kemCreatedTs);

      const nextSettings: AppSettings = {
        blockSize: blockSize ? Number(blockSize) || DEFAULT_SETTINGS.blockSize : DEFAULT_SETTINGS.blockSize,
        autoLockMins: autoLockRaw ? Math.max(0, Number(autoLockRaw) || 0) : 0,
        autoCheckUpdates: autoCheckUpdatesRaw === "true",
        ignoredUpdateVersion: ignoredUpdateVersion ?? "",
        lockOnBlur: lockOnBlurRaw === "true" || lockOnBlurRaw === "1",
        syncSmallImages: syncSmallImagesRaw === null ? true : syncSmallImagesRaw !== "false" && syncSmallImagesRaw !== "0",
        compressImages: compressImagesRaw === null ? true : compressImagesRaw !== "false" && compressImagesRaw !== "0",
        useRelayBlobBypass: useRelayBlobBypassRaw === null ? true : useRelayBlobBypassRaw !== "false" && useRelayBlobBypassRaw !== "0",
        autoRotatePrekeyDays: parsedAutoRotateDays,
        prekeyGraceDays: parsedPrekeyGraceDays,
        padSealedMessages: padSealedMessagesRaw === null ? true : padSealedMessagesRaw !== "false" && padSealedMessagesRaw !== "0",
        readReceipts: readReceiptsRaw === null ? true : readReceiptsRaw !== "false" && readReceiptsRaw !== "0",
        desktopNotifications:
          desktopNotificationsRaw === null ? true : desktopNotificationsRaw !== "false" && desktopNotificationsRaw !== "0",
        updateDownloadMode: normalizeUpdateDownloadMode(updateDownloadModeRaw),
      };

      // 0. Round-7 Important A: 先解密解析主投递追踪快照，提前识别已完成待提交 sent 的附件，防止下方 sending→failed 收敛误伤已收齐回执的 sending 父消息
      let parsedPendingAttachmentDeliveries = new Map<string, PendingAttachmentDeliveryRecord>();
      const completedPendingMsgIds = new Set<number>();
      if (pendingAttachmentDeliveriesRaw) {
        try {
          const plainPending = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            pendingAttachmentDeliveriesRaw,
            "pending-att-delivery",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          parsedPendingAttachmentDeliveries = parsePendingAttachmentDeliveries(plainPending);
          for (const rec of parsedPendingAttachmentDeliveries.values()) {
            if (rec.completedAwaitingSentCommit) {
              completedPendingMsgIds.add(rec.msgRecordId);
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }

      // 1. 先加载全部会话消息并迁移旧明文正文，同时建立跨会话附件槽位所有权索引（NEW-P0-01, NEW9-P1-01）
      const loadedMessages: Record<string, Message[]> = {};
      const referencedStorageIds = new Set<string>();
      const incomingReferencedStorageIds = new Set<string>();
      const legacySlotRefs = new Map<
        string,
        Array<{
          row: Message;
          convKey: string;
          listKey: string;
          idxInList: number;
          att: AttachmentDescriptor;
        }>
      >();
      let migrationWarnings = 0;
      const pendingSendingFailRetries: Array<{ targetKey: string; msgRecordId: number }> = [];

      const loadRows = async (rows: Message[], convKey: string, listKey: string): Promise<Message[]> => {
        const sortedRows = sortMessagesChronologically(rows);
        const decryptedRows = await decryptMessageRows(sortedRows, pqHandle);
        ensureStillActive();
        const out: Message[] = [];
        for (let rowIdx = 0; rowIdx < sortedRows.length; rowIdx++) {
          ensureStillActive();
          const rawRow = sortedRows[rowIdx];
          const wasPlain = !isLocalEncryptedString(rawRow.body);
          const plainBody = wasPlain ? rawRow.body : decryptedRows[rowIdx].body;
          const att = parseAttachmentMessage(plainBody);
          const idxInList = out.length;
          let rowStatus = rawRow.status;
          if (att) {
            const curSid = att.storageId ?? att.fileId;
            referencedStorageIds.add(curSid);
            if (att.fileId !== curSid) referencedStorageIds.add(att.fileId);
            if (rawRow.direction === "in") {
              incomingReferencedStorageIds.add(curSid);
              if (att.fileId !== curSid) incomingReferencedStorageIds.add(att.fileId);
            }
            const list = legacySlotRefs.get(curSid) ?? [];
            list.push({ row: rawRow, convKey, listKey, idxInList, att });
            legacySlotRefs.set(curSid, list);
          }
          const hasExplicitSentEvidence =
            completedPendingMsgIds.has(rawRow.id) ||
            (att !== null && att.pendingReceiptIds !== undefined && att.pendingReceiptIds.length === 0);
          if (rawRow.direction === "out" && rawRow.status === "sending" && !hasExplicitSentEvidence) {
            // NEW9-P1-01 & R3-P2-01 & I-2 & Round-7/8 Important A + Minor 2:
            // 仅对无明确完成证据的中断 sending 外发消息收敛为 failed；写库成功才改内存态，失败保留 sending 交由解锁后按原会话重试
            ensureStillActive();
            try {
              await tauri.messageSetStatus(
                rawRow.id,
                "failed",
                wsEpoch || undefined,
                activeWriteTokenRef.current ?? undefined,
              );
              ensureStillActive();
              rowStatus = "failed";
            } catch (err) {
              if (err instanceof UnlockCancelledError) throw err;
              ensureStillActive();
              pendingSendingFailRetries.push({ targetKey: listKey, msgRecordId: rawRow.id });
            }
          }
          if (wasPlain) {
            ensureStillActive();
            try {
              const encBody = await pqSession.encryptLocalStringWithSession(pqHandle, plainBody, "msg");
              ensureStillActive();
              await tauri.messageUpdateBody(rawRow.id, encBody, wsEpoch || undefined);
            } catch (err) {
              if (err instanceof UnlockCancelledError) throw err;
              const msg = err instanceof Error ? err.message : String(err);
              if (!/unknown|unsupported|未实现|未知/i.test(msg)) {
                migrationWarnings += 1;
              }
            }
            ensureStillActive();
          }
          out.push({ ...rawRow, status: rowStatus, body: plainBody });
        }
        return out;
      };

      for (const c of cs) {
        ensureStillActive();
        const listKey = String(c.id);
        const rows = await tauri.messagesList(c.id);
        ensureStillActive();
        loadedMessages[listKey] = await loadRows(rows, `c:${c.id}`, listKey);
      }
      for (const g of gs) {
        ensureStillActive();
        const rows = await tauri.messagesListByGroup(g.id);
        ensureStillActive();
        loadedMessages[g.id] = await loadRows(rows, `g:${g.id}`, g.id);
      }
      ensureStillActive();
      const unknownRows = await tauri.messagesList(null);
      ensureStillActive();
      loadedMessages[UNKNOWN_KEY] = await loadRows(unknownRows, "unknown", UNKNOWN_KEY);
      ensureStillActive();

      // 2. NEW-P0-01 & NEW2-P1-03: 按所有权索引逐槽流式迁移遗留明文附件（O(1) 内存、支持 0 字节认证终帧、整批切换全部引用后再删旧槽）
      for (const [curSid, refs] of legacySlotRefs.entries()) {
        ensureStillActive();
        try {
          const info = await tauri.attachmentInfo(curSid);
          ensureStillActive();
          if (!info.exists || !(info.legacy || info.format === "plain")) continue;

          const primaryRef = refs[0];
          const primaryAtt = primaryRef.att;
          const hasConflictingRefs = refs.some(
            (r) =>
              r.att.size !== primaryAtt.size ||
              (r.att.sha256 && primaryAtt.sha256 && r.att.sha256.toLowerCase() !== primaryAtt.sha256.toLowerCase()),
          );
          if (hasConflictingRefs) {
            migrationWarnings += 1;
            continue;
          }

          const seedHash = primaryAtt.sha256 ? primaryAtt.sha256.toLowerCase() : `sz:${info.size}`;
          const candidateSid = deriveLocalStorageId(primaryRef.row.senderFpr ?? "legacy", primaryAtt.fileId, {
            conversationKey: primaryRef.convKey,
            manifestSha256: seedHash,
          });
          const targetSid =
            candidateSid !== curSid && !referencedStorageIds.has(candidateSid)
              ? candidateSid
              : deriveLocalStorageId("migrated-v2", curSid, { manifestSha256: seedHash });
          referencedStorageIds.add(targetSid);

          const hasher = nobleSha256.create();
          let plainTotal = 0;
          let migTotal = 0;

          if (!inTauri() && typeof indexedDB !== "undefined") {
            const { iterateWebAttachmentChunks } = await import("./webDb");
            ensureStillActive();
            // Web 遗留分片数量轻量统计（不保留明文数组），再流式逐片加密
            let webChunkCount = 0;
            await iterateWebAttachmentChunks(curSid, async () => {
              ensureStillActive();
              webChunkCount += 1;
            });
            ensureStillActive();
            migTotal = webChunkCount === 0 && info.size === 0 ? 1 : webChunkCount;
            if (webChunkCount === 0 && info.size === 0) {
              const encEmpty = await pqSession.encryptLocalAttachmentChunkWithSession(
                pqHandle,
                targetSid,
                0,
                new Uint8Array(0),
                1,
              );
              ensureStillActive();
              await tauri.attachmentPutChunk(targetSid, 0, bytesToBase64(encEmpty), wsEpoch || undefined);
            } else {
              let idx = 0;
              await iterateWebAttachmentChunks(curSid, async (stored) => {
                ensureStillActive();
                hasher.update(stored);
                plainTotal += stored.byteLength;
                const encChunk = await pqSession.encryptLocalAttachmentChunkWithSession(
                  pqHandle,
                  targetSid,
                  idx,
                  stored,
                  migTotal,
                );
                ensureStillActive();
                await tauri.attachmentPutChunk(targetSid, idx, bytesToBase64(encChunk), wsEpoch || undefined);
                idx += 1;
              });
            }
          } else {
            // 原生/替身：单遍流式读取（每片最多 192 KiB），首片读完即写入 PGA2，全程 O(1) 内存
            const expectedMigTotal = info.size === 0 ? 1 : Math.ceil(info.size / FILE_CHUNK_SIZE);
            migTotal = expectedMigTotal;
            if (info.size === 0) {
              const encEmpty = await pqSession.encryptLocalAttachmentChunkWithSession(
                pqHandle,
                targetSid,
                0,
                new Uint8Array(0),
                1,
              );
              ensureStillActive();
              await tauri.attachmentPutChunk(targetSid, 0, bytesToBase64(encEmpty), wsEpoch || undefined);
            } else {
              let offset = 0;
              let chunkIdx = 0;
              while (offset < info.size) {
                ensureStillActive();
                const targetLen = Math.min(FILE_CHUNK_SIZE, info.size - offset);
                let acc = new Uint8Array(0);
                let hitEof = false;
                while (acc.byteLength < targetLen && offset < info.size) {
                  ensureStillActive();
                  const part = await tauri.attachmentReadChunk(curSid, offset, targetLen - acc.byteLength);
                  ensureStillActive();
                  const bytes = part.dataB64 ? unb64(part.dataB64) : new Uint8Array(0);
                  if (bytes.byteLength === 0) {
                    hitEof = true;
                    break;
                  }
                  if (acc.byteLength === 0) {
                    acc = bytes;
                  } else {
                    const merged = new Uint8Array(acc.byteLength + bytes.byteLength);
                    merged.set(acc, 0);
                    merged.set(bytes, acc.byteLength);
                    acc = merged;
                  }
                  offset += bytes.byteLength;
                  if (part.eof) {
                    hitEof = true;
                    break;
                  }
                }
                if (acc.byteLength === 0) break;
                hasher.update(acc);
                plainTotal += acc.byteLength;
                const encChunk = await pqSession.encryptLocalAttachmentChunkWithSession(
                  pqHandle,
                  targetSid,
                  chunkIdx,
                  acc,
                  expectedMigTotal,
                );
                zeroizeBytes(acc);
                ensureStillActive();
                await tauri.attachmentPutChunk(targetSid, chunkIdx, bytesToBase64(encChunk), wsEpoch || undefined);
                chunkIdx += 1;
                if (hitEof) break;
              }
              migTotal = chunkIdx;
            }
          }

          ensureStillActive();
          const digestHex = toHex(hasher.digest());
          const matchesDescriptor =
            plainTotal === primaryAtt.size &&
            migTotal > 0 &&
            (!primaryAtt.sha256 || digestHex === primaryAtt.sha256.toLowerCase());

          if (!matchesDescriptor) {
            ensureStillActive();
            await tauri.attachmentDelete(targetSid, wsEpoch || undefined).catch(() => {});
            ensureStillActive();
            migrationWarnings += 1;
            continue;
          }

          ensureStillActive();
          await tauri.attachmentAssemble(targetSid, migTotal, wsEpoch || undefined);
          ensureStillActive();
          const readbackOk = await verifyAssembledFileIntegrity(targetSid, primaryAtt.size, digestHex, migTotal, pqHandle);
          ensureStillActive();
          if (!readbackOk) {
            await tauri.attachmentDelete(targetSid, wsEpoch || undefined).catch(() => {});
            ensureStillActive();
            migrationWarnings += 1;
            continue;
          }

          await tauri.attachmentMarkVerified(
            targetSid,
            {
              format: "pga2",
              plainSize: primaryAtt.size,
              sha256: digestHex,
              totalChunks: migTotal,
            },
            wsEpoch || undefined,
          );
          ensureStillActive();

          // 整批更新共用该旧槽的全部消息引用；仅当全部引用更新成功才移除旧槽（NEW-P0-01）
          let allRefsUpdated = true;
          for (const ref of refs) {
            ensureStillActive();
            const updatedBody = encodeAttachmentMessage({ ...ref.att, storageId: targetSid, sha256: digestHex });
            const encUpdated = await pqSession.encryptLocalStringWithSession(pqHandle, updatedBody, "msg");
            try {
              ensureStillActive();
              await tauri.messageUpdateBody(ref.row.id, encUpdated, wsEpoch || undefined);
              loadedMessages[ref.listKey][ref.idxInList] = {
                ...loadedMessages[ref.listKey][ref.idxInList],
                body: updatedBody,
              };
            } catch (err) {
              if (err instanceof UnlockCancelledError) throw err;
              allRefsUpdated = false;
              migrationWarnings += 1;
            }
            ensureStillActive();
          }
          if (allRefsUpdated) {
            ensureStillActive();
            await tauri.attachmentDelete(curSid, wsEpoch || undefined).catch(() => {});
            ensureStillActive();
          }
        } catch (migErr) {
          // 若是会话已锁定则立即向上传播中止解锁；否则保留原附件并记入告警留待下次解锁重入
          if (migErr instanceof UnlockCancelledError || sessionEpochRef.current !== startEpoch) throw migErr;
          migrationWarnings += 1;
        }
      }
      ensureStillActive();

      const loadedPartials = await tauri.partialList();
      ensureStillActive();

      // 恢复加密会话已读水位；首次升级无记录时将既有历史基线标为已读，避免旧版本消息误亮未读
      let nextReadWatermarks: ReadWatermarkMap = {};
      let hasSavedReadWatermarks = false;
      let readWatermarksCorrupted = false;
      if (readWatermarksRaw) {
        try {
          const plainWm = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            readWatermarksRaw,
            "read-watermarks",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          nextReadWatermarks = parseReadWatermarks(plainWm);
          hasSavedReadWatermarks = true;
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          hasSavedReadWatermarks = false;
          readWatermarksCorrupted = true;
        }
      }
      const validConvKeys = new Set<string>();
      for (const c of cs) validConvKeys.add(`chat:${c.id}`);
      for (const g of gs) validConvKeys.add(`group:${g.id}`);
      let needsInitialReadWatermarkPersist = false;
      if (!hasSavedReadWatermarks) {
        nextReadWatermarks = {};
        for (const c of cs) {
          nextReadWatermarks[`chat:${c.id}`] = watermarkForMessages(loadedMessages[String(c.id)] ?? []);
        }
        for (const g of gs) {
          nextReadWatermarks[`group:${g.id}`] = watermarkForMessages(loadedMessages[g.id] ?? []);
        }
        needsInitialReadWatermarkPersist = true;
      } else {
        // 清理已删除联系人/群聊遗留的水位键，并裁剪已不存在的回填未读消息 ID
        const pruned: ReadWatermarkMap = {};
        for (const [k, v] of Object.entries(nextReadWatermarks)) {
          if (!validConvKeys.has(k)) {
            needsInitialReadWatermarkPersist = true;
            continue;
          }
          const msgKey = k.startsWith("chat:") ? k.slice(5) : k.slice(6);
          const convMsgs = loadedMessages[msgKey] ?? [];
          if (v.backfilledUnreadIds && v.backfilledUnreadIds.length > 0) {
            const liveInboundIds = new Set(convMsgs.filter((m) => m.direction === "in").map((m) => m.id));
            const filtered = normalizeBackfilledUnreadIds(
              v.backfilledUnreadIds.filter((id) => liveInboundIds.has(id)),
            );
            const cleaned: ReadWatermark = {
              lastReadCreatedAt: v.lastReadCreatedAt,
              lastReadMsgId: v.lastReadMsgId,
              ...(filtered ? { backfilledUnreadIds: filtered } : {}),
            };
            if (!watermarksEqual(v, cleaned)) needsInitialReadWatermarkPersist = true;
            pruned[k] = cleaned;
          } else {
            pruned[k] = v;
          }
        }
        nextReadWatermarks = pruned;
      }

      // 恢复持久化已读回执水位（按联系人记录已发送回执的最高水位；首次升级从既有已读水位初始化，
      // 防止重新解锁或打开历史聊天时重复向对方洪泛历史已读回执）
      let nextReadReceiptWatermarks: ReceiptWatermarkMap = {};
      if (readReceiptWatermarksRaw) {
        try {
          const plainRcptWm = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            readReceiptWatermarksRaw,
            "read-receipt-watermarks",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          const parsedRcptWm = parseReceiptWatermarks(plainRcptWm);
          for (const c of cs) {
            const ck = String(c.id);
            if (parsedRcptWm[ck]) {
              nextReadReceiptWatermarks[ck] = parsedRcptWm[ck];
            } else if (nextReadWatermarks[`chat:${c.id}`]) {
              const rw = nextReadWatermarks[`chat:${c.id}`];
              nextReadReceiptWatermarks[ck] = {
                lastReadCreatedAt: rw.lastReadCreatedAt,
                lastReadMsgId: rw.lastReadMsgId,
              };
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          for (const c of cs) {
            const rw = nextReadWatermarks[`chat:${c.id}`];
            if (rw) {
              nextReadReceiptWatermarks[String(c.id)] = {
                lastReadCreatedAt: rw.lastReadCreatedAt,
                lastReadMsgId: rw.lastReadMsgId,
              };
            }
          }
        }
      } else {
        for (const c of cs) {
          const rw = nextReadWatermarks[`chat:${c.id}`];
          if (rw) {
            nextReadReceiptWatermarks[String(c.id)] = {
              lastReadCreatedAt: rw.lastReadCreatedAt,
              lastReadMsgId: rw.lastReadMsgId,
            };
          }
        }
      }
      let loadedCerts: Cert[] = [];
      if (certsRaw) {
        try {
          const parsed = JSON.parse(certsRaw);
          if (Array.isArray(parsed)) loadedCerts = parsed as Cert[];
        } catch {
          loadedCerts = [];
        }
      }
      let loadedRevs: Revocation[] = [];
      if (revsRaw) {
        try {
          const parsed = JSON.parse(revsRaw);
          if (Array.isArray(parsed)) loadedRevs = parsed as Revocation[];
        } catch {
          loadedRevs = [];
        }
      }
      let contactIdRemap: Record<string, number> = {};
      if (contactIdRemapRaw) {
        try {
          const parsedRemap = JSON.parse(contactIdRemapRaw) as Record<string, unknown>;
          if (parsedRemap && typeof parsedRemap === "object" && !Array.isArray(parsedRemap)) {
            for (const [oldKey, newVal] of Object.entries(parsedRemap)) {
              if (typeof newVal === "number" && Number.isSafeInteger(newVal) && newVal > 0) {
                contactIdRemap[oldKey] = newVal;
              }
            }
          }
        } catch {
          contactIdRemap = {};
        }
      }
      const hasPendingContactIdRemap = Object.keys(contactIdRemap).length > 0;
      let endpointsRemapSaved = true;

      let loadedEndpoints: RoomEndpoint[] = [];
      if (savedEndpointsRaw) {
        try {
          const epWasPlain = !isLocalEncryptedString(savedEndpointsRaw);
          const plainEp = await pqSession.decryptLocalStringWithSession(pqHandle, savedEndpointsRaw, "endpoints", {
            allowLegacyPlaintext: true,
          });
          ensureStillActive();
          const parsed = JSON.parse(plainEp);
          if (Array.isArray(parsed)) {
            loadedEndpoints = parsed as RoomEndpoint[];
            // P1-29 & NEW4-P1-02 & P1-09: 解锁时先应用重复联系人迁移生成的 oldId -> survivingId 重映射，
            // 再检测历史同 groupId 不同 URL 冲突与群记录补齐
            let endpointsMigrated = false;
            if (hasPendingContactIdRemap) {
              for (let i = 0; i < loadedEndpoints.length; i += 1) {
                const ep = loadedEndpoints[i];
                if (
                  ep.contactId !== null &&
                  Object.prototype.hasOwnProperty.call(contactIdRemap, String(ep.contactId))
                ) {
                  const nextCid = contactIdRemap[String(ep.contactId)];
                  if (nextCid !== ep.contactId) {
                    loadedEndpoints[i] = { ...ep, contactId: nextCid };
                    endpointsMigrated = true;
                  }
                }
              }
            }
            // P2-02: 兼容旧版未持久化 wasApproved 的已加入房间记录，重启恢复后按 auth-only 重连而非静默重新申请
            for (let i = 0; i < loadedEndpoints.length; i += 1) {
              const ep = loadedEndpoints[i];
              if (
                ep.wasApproved === undefined &&
                ep.approvalStatus !== "pending" &&
                ep.approvalStatus !== "rejected" &&
                ep.approvalStatus !== "expired" &&
                (ep.mode === "group" ? Boolean(ep.groupId) : ep.contactId !== null)
              ) {
                loadedEndpoints[i] = { ...ep, wasApproved: true };
                endpointsMigrated = true;
              }
            }
            const seenGroupUrls = new Map<string, string>();
            for (let i = 0; i < loadedEndpoints.length; i += 1) {
              ensureStillActive();
              const ep = loadedEndpoints[i];
              if (ep.mode !== "group" || !ep.groupId) continue;
              const prevUrl = seenGroupUrls.get(ep.groupId);
              if (prevUrl && prevUrl !== ep.url) {
                const remappedGid = `${stableGroupIdForRoomUrl(ep.url)}_${toHex(
                  nobleSha256(new TextEncoder().encode(`case:${ep.url}:${ep.id}`)),
                ).slice(0, 8)}`;
                let groupReady = gs.some((g) => g.id === remappedGid);
                if (!groupReady) {
                  const baseGroup = gs.find((g) => g.id === ep.groupId);
                  try {
                    ensureStillActive();
                    const savedG = await tauri.groupUpsert({
                      id: remappedGid,
                      name: ep.name || baseGroup?.name || "加密群聊",
                      creator: baseGroup?.creator ?? "",
                      members: baseGroup?.members ?? [],
                      createdAt: ep.createdAt || Date.now(),
                    });
                    ensureStillActive();
                    gs.push(savedG);
                    loadedMessages[remappedGid] = loadedMessages[remappedGid] ?? [];
                    groupReady = true;
                  } catch (err) {
                    if (err instanceof UnlockCancelledError) throw err;
                    migrationWarnings += 1;
                  }
                }
                if (groupReady) {
                  loadedEndpoints[i] = { ...ep, groupId: remappedGid };
                  seenGroupUrls.set(remappedGid, ep.url);
                  endpointsMigrated = true;
                }
              } else {
                seenGroupUrls.set(ep.groupId, ep.url);
              }
            }
            // NEW4-P1-02: 对所有群房间端点兜底核验本地 groups 记录是否存在，缺失则离线自动补建并在失败时记录重试警告
            for (const ep of loadedEndpoints) {
              ensureStillActive();
              if (ep.mode !== "group" || !ep.groupId) continue;
              if (!gs.some((g) => g.id === ep.groupId)) {
                try {
                  ensureStillActive();
                  const savedG = await tauri.groupUpsert({
                    id: ep.groupId,
                    name: ep.name || "加密群聊",
                    creator: "",
                    members: [],
                    createdAt: ep.createdAt || Date.now(),
                  });
                  ensureStillActive();
                  gs.push(savedG);
                  loadedMessages[ep.groupId] = loadedMessages[ep.groupId] ?? [];
                } catch (err) {
                  if (err instanceof UnlockCancelledError) throw err;
                  migrationWarnings += 1;
                }
              }
            }
            // P1-05 & P1-29 & R3-P2-01 & P1-09: 旧版明文或已重映射的 roomEndpoints 自动加密落盘，写入前必须复核会话未取消
            if (epWasPlain || endpointsMigrated) {
              ensureStillActive();
              try {
                const encEp = await pqSession.encryptLocalStringWithSession(
                  pqHandle,
                  JSON.stringify(loadedEndpoints),
                  "endpoints",
                );
                ensureStillActive();
                await tauri.settingsSet("roomEndpoints", encEp);
              } catch (err) {
                if (err instanceof UnlockCancelledError) throw err;
                endpointsRemapSaved = false;
                migrationWarnings += 1;
              }
              ensureStillActive();
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
          endpointsRemapSaved = false;
          loadedEndpoints = [];
        }
      }
      if (hasPendingContactIdRemap && endpointsRemapSaved) {
        ensureStillActive();
        await tauri.settingsSet("pigeon_contact_id_remap_v1", "").catch(() => {});
        ensureStillActive();
      }

      const nextPersistedRoomBoundDmFprs = new Set<string>();
      if (roomBoundDmFprsRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(pqHandle, roomBoundDmFprsRaw, "room-bound-dm-fprs", {
            allowLegacyPlaintext: true,
          });
          ensureStillActive();
          const arr = JSON.parse(plain);
          if (Array.isArray(arr)) {
            for (const x of arr) {
              if (typeof x === "string" && normalizeFpr(x)) nextPersistedRoomBoundDmFprs.add(normalizeFpr(x));
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      const nextPersistedRoomBoundGroupIds = new Set<string>();
      if (roomBoundGroupIdsRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(pqHandle, roomBoundGroupIdsRaw, "room-bound-group-ids", {
            allowLegacyPlaintext: true,
          });
          ensureStillActive();
          const arr = JSON.parse(plain);
          if (Array.isArray(arr)) {
            for (const x of arr) {
              if (typeof x === "string" && x.trim()) nextPersistedRoomBoundGroupIds.add(x.trim().toLowerCase());
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      const nextRoomBoundDmFprs = new Set<string>(nextPersistedRoomBoundDmFprs);
      const nextRoomBoundGroupIds = new Set<string>(nextPersistedRoomBoundGroupIds);
      // R3-P2-01: 恢复工作区级加密同步图片删除墓碑（过滤已过期条目并受 512 上限约束）
      const nextPersistedSyncImgTombstones = new Map<string, number>();
      if (syncImgTombstonesRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            syncImgTombstonesRaw,
            "sync-img-tombstones",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          const obj = JSON.parse(plain) as Record<string, unknown>;
          if (obj && typeof obj === "object" && !Array.isArray(obj)) {
            const now = Date.now();
            for (const [k, exp] of Object.entries(obj)) {
              if (typeof k === "string" && k.trim() && typeof exp === "number" && Number.isFinite(exp) && exp > now) {
                nextPersistedSyncImgTombstones.set(k.trim(), exp);
              }
            }
            pruneSyncImgTombstoneMap(nextPersistedSyncImgTombstones, now);
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      const nextContactSyncClock = new Map<string, ContactSyncClockEntry>();
      if (contactSyncClockRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(pqHandle, contactSyncClockRaw, "contact-sync-clock", {
            allowLegacyPlaintext: true,
          });
          ensureStillActive();
          const obj = JSON.parse(plain) as Record<string, ContactSyncClockEntry>;
          if (obj && typeof obj === "object" && !Array.isArray(obj)) {
            for (const [k, v] of Object.entries(obj)) {
              const normK = normalizeFpr(k);
              if (normK && v && typeof v.lastUpdatedAt === "number" && Number.isSafeInteger(v.lastUpdatedAt)) {
                nextContactSyncClock.set(normK, {
                  lastUpdatedAt: v.lastUpdatedAt,
                  ...(typeof v.deletedAt === "number" && Number.isSafeInteger(v.deletedAt) ? { deletedAt: v.deletedAt } : {}),
                });
              }
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      // P1-03: 权威未核验状态直接来自 Group 记录自身（membershipUnverified），兼容合并旧版 settings 列表并按需回写至群记录
      const nextUnverifiedImportedGroups = new Set<string>();
      for (const g of gs) {
        if (g.membershipUnverified) {
          nextUnverifiedImportedGroups.add(g.id.trim().toLowerCase());
        }
      }
      if (unverifiedImportedGroupsRaw) {
        try {
          const plain = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            unverifiedImportedGroupsRaw,
            "unverified-imported-groups",
            { allowLegacyPlaintext: true },
          );
          ensureStillActive();
          const arr = JSON.parse(plain);
          if (Array.isArray(arr)) {
            for (const x of arr) {
              if (typeof x === "string" && x.trim()) {
                const gid = x.trim().toLowerCase();
                const matchIdx = gs.findIndex((g) => g.id.trim().toLowerCase() === gid);
                if (matchIdx >= 0) {
                  nextUnverifiedImportedGroups.add(gid);
                  if (!gs[matchIdx].membershipUnverified) {
                    const patched = { ...gs[matchIdx], membershipUnverified: true };
                    gs[matchIdx] = patched;
                    await tauri.groupUpsert(patched, wsEpoch || undefined).catch(() => {});
                    ensureStillActive();
                  }
                }
              }
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }

      // P1-02: 从已加载的独立房间端点补充当前绑定指纹与群组 ID，并将继承条目持久化落盘（即使旧配置尚未写入过隔离集合）
      let inheritedDmBoundAdded = false;
      let inheritedGroupBoundAdded = false;
      for (const ep of loadedEndpoints) {
        if (ep.mode === "dm") {
          if (ep.expectedPeerFpr && normalizeFpr(ep.expectedPeerFpr)) {
            const norm = normalizeFpr(ep.expectedPeerFpr);
            nextRoomBoundDmFprs.add(norm);
            if (!nextPersistedRoomBoundDmFprs.has(norm)) inheritedDmBoundAdded = true;
          }
          if (ep.contactId !== null) {
            const c = cs.find((x) => x.id === ep.contactId);
            if (c && normalizeFpr(c.fingerprint)) {
              const norm = normalizeFpr(c.fingerprint);
              nextRoomBoundDmFprs.add(norm);
              if (!nextPersistedRoomBoundDmFprs.has(norm)) inheritedDmBoundAdded = true;
            }
          }
        } else if (ep.mode === "group" && ep.groupId) {
          const gid = ep.groupId.toLowerCase();
          nextRoomBoundGroupIds.add(gid);
          if (!nextPersistedRoomBoundGroupIds.has(gid)) inheritedGroupBoundAdded = true;
        }
      }
      if (inheritedDmBoundAdded) {
        ensureStillActive();
        try {
          const encDm = await pqSession.encryptLocalStringWithSession(
            pqHandle,
            JSON.stringify([...nextRoomBoundDmFprs]),
            "room-bound-dm-fprs",
          );
          ensureStillActive();
          await tauri.settingsSet(ROOM_BOUND_DM_FPRS_SETTING, encDm, wsEpoch || undefined);
          ensureStillActive();
          for (const x of nextRoomBoundDmFprs) nextPersistedRoomBoundDmFprs.add(x);
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      if (inheritedGroupBoundAdded) {
        ensureStillActive();
        try {
          const encGrp = await pqSession.encryptLocalStringWithSession(
            pqHandle,
            JSON.stringify([...nextRoomBoundGroupIds]),
            "room-bound-group-ids",
          );
          ensureStillActive();
          await tauri.settingsSet(ROOM_BOUND_GROUP_IDS_SETTING, encGrp, wsEpoch || undefined);
          ensureStillActive();
          for (const x of nextRoomBoundGroupIds) nextPersistedRoomBoundGroupIds.add(x);
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }

      // P0-10 & NEW-P0-04 & NEW9-P1-01:
      // keepStorageIds 仅保护待恢复的入站传输/日志/OOO 以及可续传的多端同步图片；
      const keepStorageIds = new Set<string>(incomingReferencedStorageIds);
      const nextIncomingFiles = new Map<string, IncomingFileEntry>();
      const nextIncomingSyncImages = new Map<
        string,
        {
          originDeviceId: string;
          fileId: string;
          localStorageId: string;
          fileKey: Uint8Array;
          meta: SyncOutAttachmentPayload["attachment"];
          receivedChunks: Set<number>;
          contactId: number | null;
          groupId: string | null;
          peerFpr: string | null;
        }
      >();
      const readySyncImagesToFinalize: string[] = [];
      const nextOooMap = new Map<
        string,
        {
          contactId: number | null;
          groupId: string | null;
          senderFpr: string;
          chunks: Map<string, { storageId: string; chunk: FileChunkPayload }>;
        }
      >();
      let nextOooBytes = 0;
      const restoredTransfers: Record<string, FileTransferState> = {};
      const readyToFinalize: string[] = [];
      let transferListTrusted = false;

      try {
        ensureStillActive();
        const persisted = await tauri.fileTransferList();
        ensureStillActive();
        transferListTrusted = true;
        for (const rec of persisted) {
          ensureStillActive();
          // P1-14: 恢复锁定/断连前持久化在 file_transfers 中的可续传同步小图状态
          if (rec.status === "sync-receiving" && !rec.verified) {
            const ownerAlive =
              (rec.contactId === null || cs.some((c) => c.id === rec.contactId)) &&
              (rec.groupId === null || gs.some((g) => g.id === rec.groupId));
            if (!ownerAlive) {
              ensureStillActive();
              // R7-P2-01: 解锁时若发现无归属的 sync-receiving 残余检查点，先将其墓碑键合并加密并持久化到 settings，再删除检查点行
              const orphanKeys = new Set<string>();
              if (rec.storageId) orphanKeys.add(rec.storageId);
              if (rec.fileId) orphanKeys.add(rec.fileId);
              if (rec.payload) {
                try {
                  const plain = await pqSession.decryptLocalStringWithSession(pqHandle, rec.payload, "file-transfer", {
                    allowLegacyPlaintext: false,
                  });
                  ensureStillActive();
                  const data = JSON.parse(plain) as {
                    originDeviceId?: string;
                    fileId?: string;
                    localStorageId?: string;
                  };
                  if (typeof data?.localStorageId === "string" && data.localStorageId.trim()) {
                    orphanKeys.add(data.localStorageId.trim());
                  }
                  if (typeof data?.fileId === "string" && data.fileId.trim()) {
                    orphanKeys.add(data.fileId.trim());
                    if (typeof data?.originDeviceId === "string" && data.originDeviceId.trim()) {
                      orphanKeys.add(`${data.originDeviceId.trim()}:${data.fileId.trim()}`);
                    }
                  }
                } catch (err) {
                  if (err instanceof UnlockCancelledError) throw err;
                }
              }
              let tombstonePersisted = orphanKeys.size === 0;
              if (orphanKeys.size > 0) {
                try {
                  const now = Date.now();
                  const candidateTombstones = new Map(nextPersistedSyncImgTombstones);
                  for (const k of orphanKeys) {
                    const trimmed = k.trim();
                    if (trimmed && trimmed.length <= 200) {
                      candidateTombstones.set(trimmed, now + SYNC_IMG_TOMBSTONE_TTL_MS);
                    }
                  }
                  pruneSyncImgTombstoneMap(candidateTombstones, now);
                  const encTomb = await pqSession.encryptLocalStringWithSession(
                    pqHandle,
                    JSON.stringify(Object.fromEntries(candidateTombstones.entries())),
                    "sync-img-tombstones",
                  );
                  ensureStillActive();
                  await tauri.settingsSet(SYNC_IMG_TOMBSTONES_SETTING, encTomb, wsEpoch || undefined);
                  ensureStillActive();
                  nextPersistedSyncImgTombstones.clear();
                  for (const [k, exp] of candidateTombstones.entries()) {
                    nextPersistedSyncImgTombstones.set(k, exp);
                  }
                  tombstonePersisted = true;
                } catch (err) {
                  if (err instanceof UnlockCancelledError) throw err;
                }
              }
              if (tombstonePersisted) {
                await tauri.fileTransferDelete(rec.storageId, wsEpoch || undefined).catch(() => {});
                ensureStillActive();
              } else {
                keepStorageIds.add(rec.storageId);
              }
              continue;
            }
            keepStorageIds.add(rec.storageId);
            try {
              const plain = await pqSession.decryptLocalStringWithSession(pqHandle, rec.payload, "file-transfer", {
                allowLegacyPlaintext: false,
              });
              ensureStillActive();
              const data = JSON.parse(plain) as {
                kind?: string;
                originDeviceId?: string;
                fileId?: string;
                localStorageId?: string;
                fileKeyB64?: string;
                meta?: SyncOutAttachmentPayload["attachment"];
                receivedChunks?: number[];
                peerFpr?: string | null;
              };
              if (
                data?.kind === "sync-image" &&
                data.originDeviceId &&
                data.fileId &&
                data.localStorageId &&
                data.fileKeyB64 &&
                data.meta
              ) {
                const imgKey = `${data.originDeviceId}:${data.fileId}`;
                const idxSet = new Set<number>(Array.isArray(data.receivedChunks) ? data.receivedChunks : []);
                nextIncomingSyncImages.set(imgKey, {
                  originDeviceId: data.originDeviceId,
                  fileId: data.fileId,
                  localStorageId: data.localStorageId,
                  fileKey: unb64(data.fileKeyB64),
                  meta: data.meta,
                  receivedChunks: idxSet,
                  contactId: rec.contactId,
                  groupId: rec.groupId,
                  peerFpr: data.peerFpr ?? null,
                });
                restoredTransfers[data.localStorageId] = {
                  fileId: data.fileId,
                  storageId: data.localStorageId,
                  name: data.meta.name,
                  mime: data.meta.mime,
                  size: data.meta.size,
                  direction: "out",
                  completedChunks: idxSet.size,
                  totalChunks: data.meta.totalChunks,
                  stage: idxSet.size >= data.meta.totalChunks ? "verifying" : "transferring",
                  status: "receiving",
                  error: null,
                };
                if (idxSet.size >= data.meta.totalChunks) {
                  readySyncImagesToFinalize.push(imgKey);
                }
              }
            } catch (err) {
              if (err instanceof UnlockCancelledError) throw err;
            }
            continue;
          }
          if (rec.direction !== "in" || rec.verified) {
            keepStorageIds.add(rec.storageId);
            continue;
          }
          // 无论能否解密，先加入保留清单防止误删暂存分片（NEW-P0-04）
          keepStorageIds.add(rec.storageId);
          try {
            const plain = await pqSession.decryptLocalStringWithSession(pqHandle, rec.payload, "file-transfer", {
              allowLegacyPlaintext: true,
            });
            ensureStillActive();
            if (rec.status === "pending-ooo" && rec.storageId.startsWith("ooo_")) {
              const oooData = JSON.parse(plain) as {
                oooKey?: string;
                chunk?: FileChunkPayload;
                chunks?: FileChunkPayload[];
              };
              const chunksToAdd: FileChunkPayload[] = [];
              if (oooData?.chunk) chunksToAdd.push(oooData.chunk);
              if (Array.isArray(oooData?.chunks)) chunksToAdd.push(...oooData.chunks);
              if (oooData?.oooKey && chunksToAdd.length > 0) {
                // NEW7-P2-01: 先按已终验分片摘要索引（nextCompletedChunkKeys）过滤掉已完成文件的陈旧分片，
                // 避免在“解锁与终验期间持续写失败”后的下次恢复把已验证的 A0 再次拆分还原并占用配额！
                const liveChunks = chunksToAdd.filter(
                  (c) => !nextCompletedChunkKeys.has(`${oooData.oooKey}:${makeOooChunkKey(c)}`),
                );
                const skippedCompleted = chunksToAdd.length - liveChunks.length;
                if (liveChunks.length === 0) {
                  // 该 OOO 行内的全部分片均已属于已终验文件，直接安全退休而不占内存或配额
                  ensureStillActive();
                  await tauri.fileTransferDelete(rec.storageId, wsEpoch || undefined).catch(() => {});
                  ensureStillActive();
                  continue;
                }
                let entry = nextOooMap.get(oooData.oooKey);
                if (!entry) {
                  entry = {
                    contactId: rec.contactId,
                    groupId: rec.groupId,
                    senderFpr: normalizeFpr(rec.senderFpr),
                    chunks: new Map(),
                  };
                  nextOooMap.set(oooData.oooKey, entry);
                }
                // NEW6-P0-01 & NEW7-P2-01: 检测到旧版合并行（chunks 数组或无后缀 ooo_<oooKey>）或含已过滤陈旧分片时，
                // 仅将幸存的未完成分片（liveChunks）原子拆分为独立分片行，全部落盘后再删除旧合并行！
                const isLegacyCombined =
                  Array.isArray(oooData?.chunks) || rec.storageId === `ooo_${oooData.oooKey}`;
                let splitMap: Map<string, string> | null = null;
                if (isLegacyCombined || skippedCompleted > 0) {
                  const candidateSplit = new Map<string, string>();
                  let allSplitOk = true;
                  for (const c of liveChunks) {
                    ensureStillActive();
                    const ck = makeOooChunkKey(c);
                    const splitSid = `ooo_${oooData.oooKey}:${ck}`;
                    try {
                      const encSplitPayload = await pqSession.encryptLocalStringWithSession(
                        pqHandle,
                        JSON.stringify({ oooKey: oooData.oooKey, chunk: c }),
                        "file-transfer",
                      );
                      ensureStillActive();
                      await tauri.fileTransferUpsert(
                        {
                          storageId: splitSid,
                          fileId: c.fileId,
                          senderFpr: normalizeFpr(rec.senderFpr),
                          direction: "in",
                          contactId: rec.contactId,
                          groupId: rec.groupId,
                          status: "pending-ooo",
                          verified: false,
                          payload: encSplitPayload,
                          updatedAt: rec.updatedAt || Date.now(),
                        },
                        wsEpoch || undefined,
                      );
                      candidateSplit.set(ck, splitSid);
                      keepStorageIds.add(splitSid);
                    } catch (err) {
                      if (err instanceof UnlockCancelledError) throw err;
                      allSplitOk = false;
                    }
                  }
                  ensureStillActive();
                  if (allSplitOk && candidateSplit.size > 0) {
                    splitMap = candidateSplit;
                    const splitSids = new Set(candidateSplit.values());
                    if (!splitSids.has(rec.storageId)) {
                      ensureStillActive();
                      await tauri.fileTransferDelete(rec.storageId, wsEpoch || undefined).catch(() => {});
                      ensureStillActive();
                    }
                  }
                }
                for (const c of liveChunks) {
                  const chunkKey = makeOooChunkKey(c);
                  if (!entry.chunks.has(chunkKey)) {
                    const assignedSid = splitMap?.get(chunkKey) ?? rec.storageId;
                    entry.chunks.set(chunkKey, { storageId: assignedSid, chunk: c });
                    nextOooBytes += c.ctB64.length + c.nonceB64.length + 128;
                  }
                }
              }
              continue;
            }
            const data = JSON.parse(plain) as {
              manifest: FileManifestPayload;
              receivedIndices: number[];
              consumedOooStorageIds?: string[];
              seenChunkKeys?: string[];
              msgId: number;
              msgKey: string;
              sourceRelayUrl?: string;
            };
            if (!data?.manifest?.fileId) continue;
            const idxSet = new Set<number>(Array.isArray(data.receivedIndices) ? data.receivedIndices : []);
            const consumedOooSet = new Set<string>(
              Array.isArray(data.consumedOooStorageIds)
                ? data.consumedOooStorageIds.filter((x): x is string => typeof x === "string" && x.length > 0)
                : [],
            );
            const seenChunkKeySet = new Set<string>(
              Array.isArray(data.seenChunkKeys)
                ? data.seenChunkKeys.filter((x): x is string => typeof x === "string" && x.length > 0)
                : [],
            );
            const restoredSourceRelayUrl =
              typeof data.sourceRelayUrl === "string" && data.sourceRelayUrl.trim()
                ? data.sourceRelayUrl.trim()
                : undefined;
            nextIncomingFiles.set(rec.storageId, {
              storageId: rec.storageId,
              manifest: data.manifest,
              senderFpr: rec.senderFpr,
              receivedIndices: idxSet,
              consumedOooStorageIds: consumedOooSet,
              seenChunkKeys: seenChunkKeySet,
              msgId: data.msgId,
              msgKey: data.msgKey,
              contactId: rec.contactId,
              groupId: rec.groupId,
              ...(restoredSourceRelayUrl ? { sourceRelayUrl: restoredSourceRelayUrl } : {}),
            });
            restoredTransfers[rec.storageId] = {
              fileId: data.manifest.fileId,
              storageId: rec.storageId,
              name: data.manifest.name,
              mime: data.manifest.mime,
              size: data.manifest.size,
              direction: "in",
              completedChunks: idxSet.size,
              totalChunks: data.manifest.totalChunks,
              stage: idxSet.size >= data.manifest.totalChunks ? "verifying" : "transferring",
              status: "receiving",
              canRetryDownload: Boolean(data.manifest.blobBypass),
              error: null,
            };
            if (idxSet.size >= data.manifest.totalChunks) {
              readyToFinalize.push(rec.storageId);
            }
          } catch (err) {
            if (err instanceof UnlockCancelledError) throw err;
            // NEW-P0-04: 单条日志解密失败时隔离保留（绝不自动删除日志或分片）
          }
        }
      } catch (err) {
        if (err instanceof UnlockCancelledError) throw err;
        // NEW-P0-04: 列表读取失败时 transferListTrusted 保持 false，完全跳过自动清理！
        transferListTrusted = false;
      }
      ensureStillActive();

      // Round-12 Important 2: 解锁时补删本档案上一次因锁屏中断或写盘失败而遗留的已验证待删附件槽位（跳过仍被任意活消息引用的槽位）
      const nextPendingAttachmentDeletions = new Set<string>();
      let needsPendingAttachmentDeletionsPersist = false;
      if (pendingAttachmentDeletionsRaw) {
        try {
          const plainDels = await pqSession.decryptLocalStringWithSession(
            pqHandle,
            pendingAttachmentDeletionsRaw,
            "pending-att-deletions",
            { allowLegacyPlaintext: false },
          );
          ensureStillActive();
          const parsedDels = JSON.parse(plainDels) as unknown;
          if (Array.isArray(parsedDels)) {
            for (const item of parsedDels) {
              if (typeof item !== "string" || !/^[0-9a-f]{16,64}$/i.test(item)) {
                needsPendingAttachmentDeletionsPersist = true;
                continue;
              }
              if (referencedStorageIds.has(item)) {
                needsPendingAttachmentDeletionsPersist = true;
                continue;
              }
              ensureStillActive();
              try {
                await tauri.attachmentDelete(item, wsEpoch || undefined, activeWriteTokenRef.current ?? undefined);
                ensureStillActive();
                await tauri.fileTransferDelete(item, wsEpoch || undefined, activeWriteTokenRef.current ?? undefined).catch(() => {});
                ensureStillActive();
                needsPendingAttachmentDeletionsPersist = true;
              } catch (err) {
                if (err instanceof UnlockCancelledError) throw err;
                nextPendingAttachmentDeletions.add(item);
              }
            }
          }
        } catch (err) {
          if (err instanceof UnlockCancelledError) throw err;
        }
      }
      ensureStillActive();

      if (transferListTrusted) {
        ensureStillActive();
        await tauri.attachmentCleanupUnverified([...keepStorageIds], wsEpoch || undefined).catch(() => {});
      }
      ensureStillActive();

      return {
        nextSettings,
        nextPendingAttachmentDeletions,
        needsPendingAttachmentDeletionsPersist,
        deviceId: loadedDeviceId,
        deviceName: loadedDeviceName,
        savedRelayUrl: nextRelay,
        savedRelaySecret: nextRelaySecret,
        savedRelayHidden: nextRelayHidden,
        savedRelayVisibilityMap: nextRelayVisibilityMap,
        loadedPushWebhookUrl,
        loadedPushWebhookKind,
        loadedPushWebhookSyncedRelayUrl,
        loadedPrekeyLastRotatedAt,
        nextReadReceiptWatermarks,
        cs,
        gs,
        loadedMessages,
        loadedPartials,
        nextReadWatermarks,
        needsInitialReadWatermarkPersist,
        readWatermarksCorrupted,
        loadedCerts,
        loadedRevs,
        loadedEndpoints,
        nextRoomBoundDmFprs,
        nextPersistedRoomBoundDmFprs,
        nextRoomBoundGroupIds,
        nextPersistedRoomBoundGroupIds,
        nextContactSyncClock,
        nextPersistedSyncImgTombstones,
        nextUnverifiedImportedGroups,
        nextIncomingFiles,
        nextIncomingSyncImages,
        readySyncImagesToFinalize,
        nextOooMap,
        nextOooBytes,
        nextCompletedChunkKeys,
        ...(await (async () => {
          const restored = new Map<string, PendingAttachmentDeliveryRecord>();
          const pendingAttachmentSentRetries: Array<{ sid: string; targetKey: string; msgRecordId: number }> = [];
          let needsPendingAttachmentCleanup = false;
          const handledMsgIds = new Set<number>();
          const tryConvergeQueuedToSent = async (
            sid: string,
            targetKey: string,
            liveMsg: Message,
            fallbackRec: PendingAttachmentDeliveryRecord,
          ) => {
            ensureStillActive();
            try {
              await tauri.messageSetStatus(
                liveMsg.id,
                "sent",
                wsEpoch || undefined,
                activeWriteTokenRef.current ?? undefined,
              );
              ensureStillActive();
              liveMsg.status = "sent";
              needsPendingAttachmentCleanup = true;
            } catch (err) {
              if (err instanceof UnlockCancelledError) throw err;
              ensureStillActive();
              // Round-6 Minor 1: 解锁收敛 sent 写盘失败时绝不谎报界面为 sent；保留 completedAwaitingSentCommit 记录并交由解锁后统一退避重试
              fallbackRec.completedAwaitingSentCommit = true;
              fallbackRec.remainingQueuedMsgIds = new Set();
              fallbackRec.trackedPacketMsgIds = new Set();
              restored.set(sid, fallbackRec);
              pendingAttachmentSentRetries.push({ sid, targetKey, msgRecordId: liveMsg.id });
            }
          };

          for (const [sid, rec] of parsedPendingAttachmentDeliveries.entries()) {
            const liveMsg = (loadedMessages[rec.targetKey] ?? []).find((m) => m.id === rec.msgRecordId);
            if (!liveMsg || liveMsg.direction !== "out" || (liveMsg.status !== "queued" && liveMsg.status !== "sending")) {
              needsPendingAttachmentCleanup = true;
              continue;
            }
            // I-6 Important 3 & Round-6/7 Important A: 优先识别 completedAwaitingSentCommit，并与父消息正文 pendingReceiptIds 取单调交集对账；
            // 支持 queued 及带明确完成证据的 sending 父消息收敛为 sent（若 sending 实际无完成证据则兜底收敛为 failed）
            const liveAtt = parseAttachmentMessage(liveMsg.body);
            let reconciled: Set<string>;
            if (rec.completedAwaitingSentCommit) {
              reconciled = new Set<string>();
            } else if (liveAtt && liveAtt.pendingReceiptIds !== undefined) {
              const fallbackSet = new Set(liveAtt.pendingReceiptIds);
              reconciled = new Set<string>([...rec.remainingQueuedMsgIds].filter((id) => fallbackSet.has(id)));
            } else {
              reconciled = rec.remainingQueuedMsgIds;
            }
            handledMsgIds.add(liveMsg.id);
            if (reconciled.size === 0) {
              await tryConvergeQueuedToSent(sid, rec.targetKey, liveMsg, rec);
              continue;
            }
            if (liveMsg.status === "sending") {
              ensureStillActive();
              try {
                await tauri.messageSetStatus(
                  liveMsg.id,
                  "failed",
                  wsEpoch || undefined,
                  activeWriteTokenRef.current ?? undefined,
                );
                ensureStillActive();
                liveMsg.status = "failed";
              } catch (err) {
                if (err instanceof UnlockCancelledError) throw err;
                ensureStillActive();
                pendingSendingFailRetries.push({ targetKey: rec.targetKey, msgRecordId: liveMsg.id });
              }
              needsPendingAttachmentCleanup = true;
              continue;
            }
            rec.remainingQueuedMsgIds = reconciled;
            rec.trackedPacketMsgIds = new Set<string>([rec.manifestMsgId, ...reconciled]);
            restored.set(sid, rec);
          }

          // Round-6/7 Important A: 独立扫描所有未在主快照中出现的 queued 或 sending 出站附件；
          // 若正文带显式空兜底 pendingReceiptIds: []，同样收敛为 sent 或纳入解锁后退避重试
          for (const [targetKey, msgList] of Object.entries(loadedMessages)) {
            for (const liveMsg of msgList) {
              if (
                liveMsg.direction !== "out" ||
                (liveMsg.status !== "queued" && liveMsg.status !== "sending") ||
                handledMsgIds.has(liveMsg.id)
              ) {
                continue;
              }
              const liveAtt = parseAttachmentMessage(liveMsg.body);
              if (!liveAtt || liveAtt.pendingReceiptIds === undefined || liveAtt.pendingReceiptIds.length > 0) continue;
              const synthSid = (liveAtt.storageId ?? liveAtt.fileId).trim();
              if (!synthSid) continue;
              handledMsgIds.add(liveMsg.id);
              const synthRec: PendingAttachmentDeliveryRecord = {
                targetKey,
                msgRecordId: liveMsg.id,
                manifestMsgId: liveMsg.msgId,
                relayUrl: null,
                deliveryMode: liveAtt.totalChunks > 1 ? "chunked" : "blob",
                multiPacket: liveAtt.totalChunks > 1,
                sending: false,
                completedAwaitingSentCommit: true,
                receiptVersion: 1,
                persistedReceiptVersion: 1,
                baseTrackerPersisted: false,
                trackedPacketMsgIds: new Set(),
                remainingQueuedMsgIds: new Set(),
                deliveredMsgIds: new Set(),
                createdAt: liveMsg.createdAt || Date.now(),
              };
              await tryConvergeQueuedToSent(synthSid, targetKey, liveMsg, synthRec);
            }
          }

          return {
            nextPendingAttachmentDeliveries: restored,
            pendingAttachmentSentRetries,
            pendingSendingFailRetries,
            needsPendingAttachmentCleanup,
          };
        })()),
        restoredTransfers,
        readyToFinalize,
        migrationWarnings,
      };
    },
    [decryptMessageRows, hydrateSessionTokens, verifyAssembledFileIntegrity],
  );

  const commitPreparedWorkspace = useCallback(
    (
      prep: Awaited<ReturnType<typeof prepareUnlockedWorkspace>>,
      startEpoch: number,
      writeToken: number | null,
    ) => {
      const wsEpoch = workspaceEpochRef.current;
      for (const st of prep.nextIncomingFiles.values()) {
        st.sessionEpoch = startEpoch;
        st.writeToken = writeToken;
      }
      setSettingsState(prep.nextSettings);
      prekeyLastRotatedAtRef.current = prep.loadedPrekeyLastRotatedAt;
      setPrekeyLastRotatedAt(prep.loadedPrekeyLastRotatedAt);
      pushWebhookUrlRef.current = prep.loadedPushWebhookUrl;
      pushWebhookKindRef.current = prep.loadedPushWebhookKind;
      pushWebhookSyncedRelayUrlRef.current = prep.loadedPushWebhookSyncedRelayUrl;
      setPushWebhookUrl(prep.loadedPushWebhookUrl);
      setPushWebhookKind(prep.loadedPushWebhookKind);
      setPushWakeupSupported(false);
      setPushWakeupEnabledOnServer(false);
      deviceIdRef.current = prep.deviceId;
      deviceNameRef.current = prep.deviceName;
      setDeviceId(prep.deviceId);
      setDeviceName(prep.deviceName);
      relayUrlRef.current = prep.savedRelayUrl;
      relaySecretRef.current = prep.savedRelaySecret;
      relayVisibilityMapRef.current = new Map(prep.savedRelayVisibilityMap);
      relayHiddenRef.current = prep.savedRelayHidden;
      setRelayUrl(prep.savedRelayUrl);
      setRelaySecret(prep.savedRelaySecret);
      setRelayHiddenState(prep.savedRelayHidden);
      setRelayServerHidden(null);
      setRelayDirectoryEnabled(null);
      setRelayVisibilityBusy(false);
      setRelayVisibilityMap(visibilityMapToRecord(prep.savedRelayVisibilityMap));
      setRelayError(null);
      contactsRef.current = prep.cs;
      setContacts(prep.cs);
      groupsRef.current = prep.gs;
      setGroups(prep.gs);
      messagesRef.current = prep.loadedMessages;
      setMessages(prep.loadedMessages);
      readWatermarksRef.current = { ...prep.nextReadWatermarks };
      readReceiptWatermarksRef.current = { ...prep.nextReadReceiptWatermarks };
      readWatermarksReadyRef.current = true;
      setReadWatermarks({ ...prep.nextReadWatermarks });
      setReadWatermarksReady(true);
      if (prep.needsInitialReadWatermarkPersist) {
        persistReadWatermarksNow({ startEpoch, wsEpoch, writeToken });
      }
      if (prep.readWatermarksCorrupted) {
        toast("本地已读进度校验失败，已重置为当前最新位置", "error");
      }
      setPartials(prep.loadedPartials);
      myCertsRef.current = prep.loadedCerts;
      setMyCerts(prep.loadedCerts);
      myRevocationsRef.current = prep.loadedRevs;
      setMyRevocations(prep.loadedRevs);
      roomEndpointsRef.current = prep.loadedEndpoints;
      setRoomEndpoints(prep.loadedEndpoints);
      roomBoundDmFprsRef.current = prep.nextRoomBoundDmFprs;
      persistedRoomBoundDmFprsRef.current = prep.nextPersistedRoomBoundDmFprs;
      roomBoundGroupIdsRef.current = prep.nextRoomBoundGroupIds;
      persistedRoomBoundGroupIdsRef.current = prep.nextPersistedRoomBoundGroupIds;
      setContactSyncClockMap(prep.nextContactSyncClock);
      setPersistedSyncImgTombstonesMap(new Map(prep.nextPersistedSyncImgTombstones));
      for (const k of prep.nextPersistedSyncImgTombstones.keys()) {
        tombstonedStorageIdsRef.current.add(k);
      }
      unverifiedImportedGroupIdsRef.current = prep.nextUnverifiedImportedGroups;
      setUnverifiedImportedGroupIds([...prep.nextUnverifiedImportedGroups]);
      incomingFilesRef.current = prep.nextIncomingFiles;
      incomingSyncImagesRef.current = prep.nextIncomingSyncImages;
      incomingOutOfOrderRef.current = prep.nextOooMap;
      incomingOutOfOrderBytesRef.current = prep.nextOooBytes;
      completedChunkKeysRef.current = prep.nextCompletedChunkKeys;
      // I-6 & Round-6 Important A / Minor 1: 在连接中继与订阅 delivered 回执之前恢复持久化的多子包附件待确认集合与未完成的 sent 提交重试
      pendingAttachmentDeliveryRef.current.clear();
      attachmentPacketToParentRef.current.clear();
      for (const [sid, rec] of prep.nextPendingAttachmentDeliveries.entries()) {
        pendingAttachmentDeliveryRef.current.set(sid, rec);
        if (!rec.completedAwaitingSentCommit) {
          for (const pid of rec.trackedPacketMsgIds) {
            attachmentPacketToParentRef.current.set(pid, sid);
          }
        }
      }
      let hasUnlockDeferredStatusRetry = false;
      if (prep.pendingAttachmentSentRetries.length > 0) {
        for (const item of prep.pendingAttachmentSentRetries) {
          pendingAttachmentDeferredQueuedRef.current.set(item.sid, {
            targetKey: item.targetKey,
            msgRecordId: item.msgRecordId,
            startEpoch,
            wsEpoch,
            writeToken,
            desiredStatus: "sent",
          });
        }
        hasUnlockDeferredStatusRetry = true;
      }
      if (prep.pendingSendingFailRetries.length > 0) {
        for (const item of prep.pendingSendingFailRetries) {
          pendingAttachmentDeferredQueuedRef.current.set(`unlock-fail:${item.msgRecordId}`, {
            targetKey: item.targetKey,
            msgRecordId: item.msgRecordId,
            startEpoch,
            wsEpoch,
            writeToken,
            desiredStatus: "failed",
          });
        }
        hasUnlockDeferredStatusRetry = true;
      }
      if (hasUnlockDeferredStatusRetry) {
        scheduleDeferredAttachmentStatusRetry();
      }
      if (prep.needsPendingAttachmentCleanup) {
        void persistPendingAttachmentDeliveries({ startEpoch, wsEpoch, writeToken });
      }
      pendingAttachmentDeletionsRef.current = new Set(prep.nextPendingAttachmentDeletions);
      if (prep.needsPendingAttachmentDeletionsPersist) {
        void persistPendingAttachmentDeletions({ startEpoch, wsEpoch, writeToken });
      }
      if (prep.nextPendingAttachmentDeletions.size > 0) {
        schedulePendingAttachmentDeletionsRetry({ startEpoch, wsEpoch, writeToken });
      }
      setFileTransfers(prep.restoredTransfers);
      for (const imgKey of prep.readySyncImagesToFinalize) {
        const st = prep.nextIncomingSyncImages.get(imgKey);
        if (!st) continue;
        void (async () => {
          const stillValid = () =>
            sessionEpochRef.current === startEpoch &&
            activeWriteTokenRef.current === writeToken &&
            unlockedRef.current &&
            incomingSyncImagesRef.current.get(imgKey) === st &&
            isSyncImageOwnerAlive(st);
          if (!stillValid()) return;
          try {
            await tauri.attachmentAssemble(st.localStorageId, st.meta.totalChunks, wsEpoch || undefined, writeToken ?? undefined);
            if (!stillValid()) return;
            const ok = await verifyAssembledFileIntegrity(st.localStorageId, st.meta.size, st.meta.sha256, st.meta.totalChunks);
            if (!stillValid()) return;
            if (ok) {
              await tauri.attachmentMarkVerified(
                st.localStorageId,
                {
                  format: "pga2",
                  plainSize: st.meta.size,
                  sha256: st.meta.sha256,
                  totalChunks: st.meta.totalChunks,
                },
                wsEpoch || undefined,
                writeToken ?? undefined,
              );
              if (!stillValid()) return;
              await tauri.fileTransferDelete(st.localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
              updateFileTransfer(st.localStorageId, {
                completedChunks: st.meta.totalChunks,
                stage: "ready",
                status: "ready",
                error: null,
              });
            } else {
              await tauri.attachmentDelete(st.localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
              await tauri.fileTransferDelete(st.localStorageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
              updateFileTransfer(st.localStorageId, {
                stage: "error",
                status: "error",
                error: "同步图片校验失败",
              });
            }
            zeroizeBytes(st.fileKey);
            if (incomingSyncImagesRef.current.get(imgKey) === st) {
              incomingSyncImagesRef.current.delete(imgKey);
            }
          } catch {
            // 保持可重试状态
          }
        })();
      }
      if (prep.migrationWarnings > 0) {
        toast(`有 ${prep.migrationWarnings} 项历史记录未完成静态加密迁移（已完整保留原件，下次解锁自动重试）`, "info");
      }

      // P0-10 & NEW7-P1-01 & NEW8-P1-01: 对锁定前已收齐分片但未完成最终校验的传输自动重入组装与 SHA-256 校验，
      // 严格绑定发起会话代次、工作区代次与活跃写令牌，并与在线分片共用同一按槽串行队列 withFileSlotLock(sid)！
      // 同时对解锁恢复后已存在清单且仍有持久 pending-ooo 分片的传输自动排空续传！
      const readySet = new Set(prep.readyToFinalize);
      for (const sid of prep.readyToFinalize) {
        const st = prep.nextIncomingFiles.get(sid);
        if (st) {
          void withFileSlotLock(sid, async () => {
            if (
              sessionEpochRef.current !== startEpoch ||
              activeWriteTokenRef.current !== writeToken ||
              !unlockedRef.current ||
              st.completed ||
              incomingFilesRef.current.get(sid) !== st
            ) {
              return;
            }
            await finalizeIncomingTransfer(st, startEpoch, wsEpoch, writeToken);
          }).catch(() => {});
        }
      }
      if (prep.nextOooMap.size > 0) {
        for (const [sid, st] of prep.nextIncomingFiles.entries()) {
          if (readySet.has(sid)) continue;
          const normSender = normalizeFpr(st.senderFpr);
          const convKey = st.groupId
            ? `g:${st.groupId}`
            : st.contactId != null
              ? `c:${st.contactId}`
              : `p:${normSender}`;
          const candidateKeys = new Set<string>([
            deriveLocalStorageId(normSender, st.manifest.fileId, { conversationKey: convKey }),
            deriveLocalStorageId(normSender, st.manifest.fileId, { conversationKey: `p:${normSender}` }),
            deriveLocalStorageId(normSender, st.manifest.fileId),
          ]);
          for (const k of candidateKeys) {
            if (prep.nextOooMap.has(k)) {
              void drainBufferedOooForKey(st, k, { startEpoch, wsEpoch, writeToken }).catch(() => {});
            }
          }
        }
      }
    },
    [
      drainBufferedOooForKey,
      finalizeIncomingTransfer,
      isSyncImageOwnerAlive,
      persistPendingAttachmentDeletions,
      persistPendingAttachmentDeliveries,
      persistReadWatermarksNow,
      scheduleDeferredAttachmentStatusRetry,
      schedulePendingAttachmentDeletionsRetry,
      toast,
      updateFileTransfer,
      verifyAssembledFileIntegrity,
      withFileSlotLock,
    ],
  );

  const hydrateUnlockedWorkspace = useCallback(
    async (pqHandle: pqSession.LocalPqHandle | null = null) => {
      const startEpoch = sessionEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      if (!pqHandle && !pqSession.isPqUnlocked()) throw new Error("本地数据密钥未就绪");
      const prep = await prepareUnlockedWorkspace(pqHandle, workspaceEpochRef.current, startEpoch);
      commitPreparedWorkspace(prep, startEpoch, writeToken);
      return {
        savedRelayUrl: prep.savedRelayUrl,
        savedRelaySecret: prep.savedRelaySecret,
        loadedEndpoints: prep.loadedEndpoints,
      };
    },
    [commitPreparedWorkspace, prepareUnlockedWorkspace],
  );

  // P0-08, P1-01 & NEW-P1-04: 跨标签页状态同步（严格按当前标签页绑定 profileId 隔离）+ IndexedDB versionchange 自动关闭旧句柄
  useEffect(() => {
    const handleSyncMsg = (raw: unknown) => {
      const ev = raw as { kind?: string; epoch?: string; profileId?: string; sender?: string } | null;
      if (!ev || ev.sender === instanceIdRef.current) return;
      const evProfileId = typeof ev.profileId === "string" && ev.profileId ? ev.profileId : DEFAULT_PROFILE_ID;
      const boundProfile = activeProfileIdRef.current;
      if (evProfileId !== boundProfile) return;
      if (ev.kind === "wipe") {
        lockInternal(false);
        workspaceEpochRef.current = "";
        setGateStatus({ exists: false, hasPassphrase: false, workspaceEpoch: "" });
      } else if (ev.kind === "lock" || ev.kind === "identity-changed") {
        lockInternal(false);
        void fetchGateStatus()
          .then((st) => {
            if (activeProfileIdRef.current !== boundProfile) return;
            workspaceEpochRef.current = st.workspaceEpoch;
            setGateStatus(st);
          })
          .catch(() => {});
      }
    };

    const unsubVersionChange = onWebDbVersionChange(() => {
      lockInternal(false);
      setInitError("检测到其他标签页变更了本身份本地数据库，当前连接已安全关闭，请关闭本页或刷新后继续。");
      setInitState("error");
    });

    let bc: BroadcastChannel | null = null;
    try {
      if (typeof BroadcastChannel !== "undefined") {
        bc = new BroadcastChannel(WORKSPACE_SYNC_CHANNEL);
        bc.onmessage = (e) => handleSyncMsg(e.data);
      }
    } catch {
      bc = null;
    }
    const onStorage = (e: StorageEvent) => {
      const expectedKey = scopedProfileLsKey(WORKSPACE_SYNC_LS_KEY, activeProfileIdRef.current);
      if (e.key !== expectedKey || !e.newValue) return;
      try {
        handleSyncMsg(JSON.parse(e.newValue));
      } catch {
        // 忽略
      }
    };
    if (typeof window !== "undefined") {
      window.addEventListener("storage", onStorage);
    }
    return () => {
      unsubVersionChange();
      try {
        bc?.close();
      } catch {
        // 忽略
      }
      if (typeof window !== "undefined") {
        window.removeEventListener("storage", onStorage);
      }
    };
  }, [fetchGateStatus, lockInternal]);

  const refreshProfileRegistry = useCallback(async () => {
    try {
      const snap = await tauri.profileList();
      if (snap && typeof snap.activeProfileId === "string" && Array.isArray(snap.profiles) && snap.profiles.length > 0) {
        activeProfileIdRef.current = snap.activeProfileId;
        setActiveProfileId(snap.activeProfileId);
        setProfiles(snap.profiles);
        return snap;
      }
    } catch {
      // 兼容精简测试替身未实现 profile_list
    }
    return null;
  }, []);

  const refreshSecurityPosture = useCallback(async () => {
    try {
      const posture = await tauri.securityPosture();
      if (posture && typeof posture.kdfDefault === "string") {
        setSecurityPosture(posture);
        return posture;
      }
    } catch {
      // 兼容精简测试替身未实现 security_posture
    }
    return null;
  }, []);

  const syncActiveProfileMeta = useCallback(
    async (opts: { label?: string; fingerprintPrefix?: string }) => {
      try {
        const updated = await tauri.profileUpdateMeta(activeProfileIdRef.current, opts);
        if (updated && typeof updated.id === "string") {
          setProfiles((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
        }
      } catch {
        // 兼容精简测试替身未实现 profile_update_meta
      }
    },
    [],
  );

  const loadActiveProfileGateSnapshot = useCallback(async () => {
    const [gate, wipeRaw, failLimitRaw, failCountRaw] = await Promise.all([
      fetchGateStatus(),
      tauri.settingsGet(WIPE_VERIFIER_KEY),
      tauri.settingsGet(FAILED_WIPE_LIMIT_KEY),
      tauri.settingsGet(FAILED_UNLOCK_COUNT_KEY),
    ]);
    workspaceEpochRef.current = gate.workspaceEpoch;
    setGateStatus(gate);
    wipeVerifierRawRef.current = wipeRaw;
    const nextProtection: WipeProtectionStatus = {
      hasWipePassphrase: !!parseWipeVerifier(wipeRaw),
      failedWipeLimit: parseFailedWipeLimit(failLimitRaw),
      failedUnlockCount: parseFailedUnlockCount(failCountRaw),
    };
    wipeProtectionRef.current = nextProtection;
    setWipeProtection(nextProtection);
    return gate;
  }, [fetchGateStatus]);

  const enqueueProfileOp = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const prev = profileSwitchChainRef.current;
    const next = prev.catch(() => {}).then(fn);
    profileSwitchChainRef.current = next;
    return next;
  }, []);

  const applyPendingWipeGateForProfile = useCallback(
    (profileId: string, gate: { exists: boolean; workspaceEpoch: string } | null) => {
      const outcome = inspectAndPrunePendingWipeRetry(profileId, gate);
      if (outcome.status === "unbound") {
        setPendingWipeUnbound(true);
        setInitError(outcome.message);
        setInitState("error");
      } else if (outcome.status === "bound") {
        setPendingWipeUnbound(false);
        setInitError(outcome.message);
        setInitState("error");
      } else {
        setPendingWipeUnbound(false);
        setInitError(null);
        setInitState("ready");
      }
      return outcome;
    },
    [],
  );

  const performStrictProfileSwitch = useCallback(
    async (targetProfileId: string) => {
      // 严格单活切换序列：1) 立即锁定断网并清空全部内存态 → 2) 刷新原生锁 → 3) 原子切换物理沙箱 → 4) 同步 lockGen 与原生会话 → 5) 重载目标门禁与待清理标记检查
      lockInternal(true);
      await pgp.lockIdentityAsync().catch(() => {});
      const rid = pgp.getNativeSessionBinding()?.rendererId ?? "";
      const res = await tauri.profileSwitch(targetProfileId, rid);
      pgp.syncNativeFloorFromReset(res.lockGen);
      if (pgp.hasNativeCoreBridge()) {
        await pgp.initNativeSession(true);
      }
      activeProfileIdRef.current = res.activeProfileId;
      setActiveProfileId(res.activeProfileId);
      setProfiles(res.profiles);
      setSettingsState(DEFAULT_SETTINGS);
      relayUrlRef.current = "";
      relaySecretRef.current = "";
      setRelayUrl("");
      setRelaySecret("");
      setView(null);
      const gate = await loadActiveProfileGateSnapshot();
      // P2-06 & R2-P2-02: 切换至目标档案后统一校验过时/未绑定/已绑定待重试清理标记
      applyPendingWipeGateForProfile(res.activeProfileId, gate);
      setReady(true);
      void refreshSecurityPosture();
    },
    [applyPendingWipeGateForProfile, loadActiveProfileGateSnapshot, lockInternal, refreshSecurityPosture],
  );

  const switchProfile = useCallback(
    (profileId: string) => enqueueProfileOp(() => performStrictProfileSwitch(profileId)),
    [enqueueProfileOp, performStrictProfileSwitch],
  );

  const createProfile = useCallback(
    (label?: string) =>
      enqueueProfileOp(async () => {
        const created = await tauri.profileCreate(label);
        // P2-06: 档案落盘后立即同步 React 列表状态，避免后续切换异常导致 UI 与磁盘列表不一致
        setProfiles((prev) => (prev.some((p) => p.id === created.id) ? prev : [...prev, created]));
        await performStrictProfileSwitch(created.id);
        return created;
      }),
    [enqueueProfileOp, performStrictProfileSwitch],
  );

  const renameProfileLabel = useCallback(
    (profileId: string, label: string) =>
      enqueueProfileOp(async () => {
        const trimmed = label.trim();
        if (!trimmed) throw new Error("身份名称不能为空");
        const updated = await tauri.profileUpdateMeta(profileId, { label: trimmed });
        setProfiles((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
        return updated;
      }),
    [enqueueProfileOp],
  );

  const deleteProfile = useCallback(
    (profileId: string) =>
      enqueueProfileOp(async () => {
        if (profileId === DEFAULT_PROFILE_ID) {
          throw new Error("默认身份档案受保护，不可直接移除；如需清空该身份数据，请在设置中执行清除本机数据");
        }
        const deletingActive = profileId === activeProfileIdRef.current;
        if (deletingActive) {
          lockInternal(true);
          await pgp.lockIdentityAsync().catch(() => {});
        }
        const rid = pgp.getNativeSessionBinding()?.rendererId ?? "";
        const res = await tauri.profileDelete(profileId, rid);
        clearProfileScopedLsKeys(profileId);
        clearAllStoredTokens(profileId);
        activeProfileIdRef.current = res.activeProfileId;
        setActiveProfileId(res.activeProfileId);
        setProfiles(res.profiles);
        if (deletingActive) {
          pgp.syncNativeFloorFromReset(res.lockGen);
          if (pgp.hasNativeCoreBridge()) {
            await pgp.initNativeSession(true);
          }
          setSettingsState(DEFAULT_SETTINGS);
          relayUrlRef.current = "";
          relaySecretRef.current = "";
          setRelayUrl("");
          setRelaySecret("");
          setView(null);
          const gate = await loadActiveProfileGateSnapshot();
          applyPendingWipeGateForProfile(res.activeProfileId, gate);
          setReady(true);
          void refreshSecurityPosture();
        }
      }),
    [applyPendingWipeGateForProfile, enqueueProfileOp, loadActiveProfileGateSnapshot, lockInternal, refreshSecurityPosture],
  );

  useEffect(() => {
    let alive = true;
    const bootEpoch = sessionEpochRef.current;
    (async () => {
      try {
        await refreshProfileRegistry();
        void refreshSecurityPosture();

        // P0-07 & NEW3-P0-02 & NEW5-P0-03 & R2-P2-02: 冷启动消费上次中断的待重试清理标记；
        // 与档案切换/删除回退共享同一套判定逻辑，若工作区已切换为新代次身份则清除过时标记；
        // 若为未绑定目标代次/指纹的旧版纯文本标记且当前存在身份，拒绝自动清理并展示非破坏性恢复选项；
        // 若为当前已绑定待清理标记，则保持错误恢复态等待用户重试清理。
        try {
          if (typeof localStorage !== "undefined") {
            const pendingKey = scopedProfileLsKey(PENDING_WIPE_RETRY_KEY, activeProfileIdRef.current);
            const pendingWipe = localStorage.getItem(pendingKey);
            if (pendingWipe) {
              const probeGate = await fetchGateStatus().catch(() => null);
              const wipeOutcome = inspectAndPrunePendingWipeRetry(activeProfileIdRef.current, probeGate);
              if (wipeOutcome.status === "unbound") {
                setPendingWipeUnbound(true);
                setInitError(wipeOutcome.message);
                setInitState("error");
                return;
              }
              if (wipeOutcome.status === "bound") {
                setPendingWipeUnbound(false);
                setInitError(wipeOutcome.message);
                setInitState("error");
                return;
              }
              setPendingWipeUnbound(false);
            } else {
              setPendingWipeUnbound(false);
            }
          }
        } catch {
          // 忽略无 localStorage 环境
        }

        if (pgp.hasNativeCoreBridge()) {
          await pgp.initNativeSession(false);
        }
        // P1-01 & P0-04: 启动只读取门禁元信息（绝不读入受保护身份的姓名/邮箱/指纹/私钥），读取异常进入错误恢复态而非新建页
        const [gate, wipeRaw, failLimitRaw, failCountRaw] = await Promise.all([
          fetchGateStatus(),
          tauri.settingsGet(WIPE_VERIFIER_KEY),
          tauri.settingsGet(FAILED_WIPE_LIMIT_KEY),
          tauri.settingsGet(FAILED_UNLOCK_COUNT_KEY),
        ]);
        if (!alive || sessionEpochRef.current !== bootEpoch) return;
        workspaceEpochRef.current = gate.workspaceEpoch;
        setGateStatus(gate);
        wipeVerifierRawRef.current = wipeRaw;
        const nextProtection: WipeProtectionStatus = {
          hasWipePassphrase: !!parseWipeVerifier(wipeRaw),
          failedWipeLimit: parseFailedWipeLimit(failLimitRaw),
          failedUnlockCount: parseFailedUnlockCount(failCountRaw),
        };
        wipeProtectionRef.current = nextProtection;
        setWipeProtection(nextProtection);

        // 仅当旧身份未设口令时自动解锁并加载工作区；有口令时保持全屏门禁且零 PII / 零业务数据预加载
        if (gate.exists && !gate.hasPassphrase) {
          let decryptedPgp: pgp.LocalPgpKeyHandle | null = null;
          let stagedPq: pqSession.LocalPqHandle | null = null;
          let pendingPqToDiscard: string | null = null;
          let pgpCommitted = false;
          let pqCommitted = false;
          try {
            const id = await tauri.identityGet();
            if (!alive || !id || id.hasPassphrase) {
              setInitState("ready");
              return;
            }
            let activeId = id;
            let activeWsEpoch = gate.workspaceEpoch;
            decryptedPgp = await pgp.decryptPrivateKeyLocal(id.privateKey, "");
            if (id.pqKeys) {
              stagedPq = await pqSession.stageUnprotectPqKeyring(id.pqKeys, "");
            } else {
              const createdPq = await pqSession.createProtectedKeyring("");
              pendingPqToDiscard = createdPq.pqKeysRef;
              activeId = await tauri.identitySave({ ...id, pqKeys: createdPq.pqKeysRef }, activeWsEpoch || undefined);
              const refreshedGate = await fetchGateStatus();
              activeWsEpoch = refreshedGate.workspaceEpoch;
              stagedPq = await pqSession.stageUnprotectPqKeyring(createdPq.pqKeysRef, "");
            }
            const sigRes = await ensureMyBundlePgpSig(activeId, stagedPq.meta, decryptedPgp);
            const prep = await prepareUnlockedWorkspace(stagedPq, activeWsEpoch, bootEpoch);
            const preBundle = await refreshMyBundle(stagedPq, {
              id: activeId,
              meta: stagedPq.meta,
              certs: prep.loadedCerts,
              revocations: prep.loadedRevs,
              pgpSig: sigRes,
            });
            const latestGate = await fetchGateStatus();
            // 最终同步门禁检查：所有 await 结束后一次性提交状态（NEW-P0-03）
            if (
              !alive ||
              sessionEpochRef.current !== bootEpoch ||
              !latestGate.exists ||
              latestGate.hasPassphrase ||
              (activeWsEpoch && latestGate.workspaceEpoch !== activeWsEpoch)
            ) {
              return;
            }
            await pgp.commitUnlockedPrivateKey(decryptedPgp);
            pgpCommitted = true;
            const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
            pqCommitted = true;
            if (!alive || sessionEpochRef.current !== bootEpoch) {
              pgp.lockIdentity();
              return;
            }
            bundlePgpSigRef.current = sigRes;
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            pqMetaRef.current = committedMeta;
            myBundleRef.current = preBundle;
            sessionPassRef.current = "";
            identityRef.current = activeId;
            setIdentity(activeId);
            const writeToken = activateWriteSession();
            unlockedRef.current = true;
            setUnlocked(true);
            commitPreparedWorkspace(prep, bootEpoch, writeToken);
            if (!demoMode && prep.savedRelayUrl) {
              const t = setTimeout(() => {
                if (alive && sessionEpochRef.current === bootEpoch) {
                  connectRelay(prep.savedRelayUrl, prep.savedRelaySecret);
                }
              }, 100);
              startupTimersRef.current.push(t);
            }
            if (!demoMode && prep.loadedEndpoints.length > 0) {
              const t = setTimeout(() => {
                if (alive && sessionEpochRef.current === bootEpoch) connectSavedRoomEndpoints(prep.loadedEndpoints);
              }, 120);
              startupTimersRef.current.push(t);
            }
          } catch (unlockErr) {
            pgp.lockIdentity();
            pqMetaRef.current = null;
            myBundleRef.current = null;
            bundlePgpSigRef.current = null;
            sessionPassRef.current = "";
            identityRef.current = null;
            setIdentity(null);
            toast(`自动解锁失败，请手动解锁：${unlockErr instanceof Error ? unlockErr.message : String(unlockErr)}`, "error");
          } finally {
            if (!pgpCommitted && decryptedPgp) {
              await pgp.discardLocalPrivateKey(decryptedPgp).catch(() => {});
            }
            if (!pqCommitted && stagedPq) {
              await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
            }
            if (pendingPqToDiscard) {
              await pqSession.discardPendingPqKey(pendingPqToDiscard).catch(() => {});
            }
          }
        }
        setInitState("ready");
      } catch (e) {
        if (!alive) return;
        // P0-04: 初始化存储读取异常时停在可重试的错误恢复屏，绝不误入新建身份引导页导致覆盖风险
        setInitError(e instanceof Error ? e.message : String(e));
        setInitState("error");
      } finally {
        if (alive) setReady(true);
      }
    })();
    return () => {
      alive = false;
      clearStartupTimers();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initSeq]);

  // 自动锁定：闲置超时与切后台锁定（NEW-P2-02: 先判定隐藏状态再安装闲置监听器，杜绝提前返回泄漏监听器）
  useEffect(() => {
    if (!unlocked || !identity?.hasPassphrase) return;
    if (settings.lockOnBlur && typeof document !== "undefined" && document.visibilityState === "hidden") {
      lock();
      return;
    }

    const cleanups: Array<() => void> = [];

    if (settings.autoLockMins > 0 && typeof window !== "undefined") {
      const timeoutMs = settings.autoLockMins * 60_000;
      let timer: ReturnType<typeof setTimeout> | null = null;
      const reset = () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          lock();
        }, timeoutMs);
      };
      const events = ["pointerdown", "keydown", "touchstart", "wheel"] as const;
      for (const ev of events) window.addEventListener(ev, reset, { passive: true });
      reset();
      cleanups.push(() => {
        if (timer) clearTimeout(timer);
        for (const ev of events) window.removeEventListener(ev, reset);
      });
    }

    if (settings.lockOnBlur && typeof document !== "undefined") {
      const onVis = () => {
        if (document.visibilityState === "hidden") lock();
      };
      document.addEventListener("visibilitychange", onVis);
      cleanups.push(() => document.removeEventListener("visibilitychange", onVis));
    }

    return () => {
      for (const fn of cleanups) fn();
    };
  }, [unlocked, identity?.hasPassphrase, settings.autoLockMins, settings.lockOnBlur, lock]);

  // ---------- 身份 ----------

  const createIdentity = useCallback(
    async (opts: {
      name: string;
      email: string;
      passphrase: string;
      curve: pgp.CurveId;
      wipePassphrase?: string;
      failedWipeLimit?: number;
    }) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        // P1-03: 新建、导入、改密统一执行非空主口令至少 6 位规则
        if (opts.passphrase && opts.passphrase.length < 6) {
          throw new Error("访问口令至少需要 6 位字符");
        }
        if (opts.wipePassphrase && opts.wipePassphrase.trim()) {
          if (!opts.passphrase) throw new Error("请先设置访问口令，再配置备用抹除口令");
          if (opts.wipePassphrase === opts.passphrase) {
            throw new Error("备用抹除口令不能与访问口令相同");
          }
          if (opts.wipePassphrase.length < 6) {
            throw new Error("备用抹除口令至少需要 6 位字符");
          }
        }
        const gen = await pgp.generateIdentity({
          name: opts.name,
          email: opts.email,
          passphrase: opts.passphrase,
          curve: opts.curve,
        });
        const id: Identity = {
          name: opts.name,
          email: opts.email,
          publicKey: gen.publicKey,
          privateKey: gen.privateKey,
          fingerprint: normalizeFpr(gen.fingerprint),
          curve: opts.curve,
          hasPassphrase: !!opts.passphrase,
          createdAt: Date.now(),
        };
        let decrypted: pgp.LocalPgpKeyHandle | null = null;
        let stagedPq: pqSession.LocalPqHandle | null = null;
        let pendingPqRef: string | null = null;
        let pgpCommitted = false;
        let pqCommitted = false;
        try {
          const createdPq = await pqSession.createProtectedKeyring(opts.passphrase);
          pendingPqRef = createdPq.pqKeysRef;
          decrypted = await pgp.decryptPrivateKeyLocal(id.privateKey, opts.passphrase);
          stagedPq = await pqSession.stageUnprotectPqKeyring(createdPq.pqKeysRef, opts.passphrase);
          const sigRes = await ensureMyBundlePgpSig(id, createdPq.meta, decrypted);
          const preBundle = await refreshMyBundle(stagedPq, {
            id,
            meta: createdPq.meta,
            certs: [],
            revocations: [],
            pgpSig: sigRes,
          });
          // P0-01: 预生成独立主口令校验证明（与 OpenPGP 私钥包解耦）
          const primaryVerifier = opts.passphrase ? await createPrimaryPassphraseVerifier(opts.passphrase) : "";
          const wipeVerifier =
            opts.wipePassphrase && opts.wipePassphrase.trim() ? await createWipeVerifier(opts.wipePassphrase) : null;
          if (sessionEpochRef.current !== startEpoch) {
            throw new Error("创建身份期间会话已被锁定，操作已中止");
          }
          // P0-04: 条件仅空库可创建，防止误覆盖已有身份
          let saved: Identity;
          let nextEpoch = "";
          try {
            const res = await tauri.identityCreateIfEmpty({ ...id, pqKeys: createdPq.pqKeysRef });
            saved = res.identity;
            nextEpoch = res.workspaceEpoch;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/unknown|unsupported|未实现|未知/i.test(msg)) {
              const existing = await tauri.identityGet();
              if (existing) throw new Error("本机已存在身份，已阻止覆盖");
              saved = await tauri.identitySave({ ...id, pqKeys: createdPq.pqKeysRef });
            } else {
              throw err;
            }
          }

          const failLimit = opts.failedWipeLimit ? parseFailedWipeLimit(String(opts.failedWipeLimit)) : 0;
          const initEntries: Array<{ key: string; value: string }> = [
            { key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier },
            { key: FAILED_UNLOCK_COUNT_KEY, value: "0" },
          ];
          if (wipeVerifier) initEntries.push({ key: WIPE_VERIFIER_KEY, value: wipeVerifier });
          if (failLimit > 0) initEntries.push({ key: FAILED_WIPE_LIMIT_KEY, value: String(failLimit) });
          // NEW-P0-03: 绑定工作区代次批量落盘安全配置，杜绝并发切身份时把初始设置串写到其他工作区
          if (!nextEpoch) {
            nextEpoch = (await fetchGateStatus()).workspaceEpoch;
          }
          if (nextEpoch) {
            try {
              await tauri.settingsBatchSetGuarded(initEntries, nextEpoch, false);
            } catch (batchErr) {
              const msg = batchErr instanceof Error ? batchErr.message : String(batchErr);
              if (/unknown|unsupported|未实现|未知/i.test(msg)) {
                for (const entry of initEntries) {
                  await tauri.settingsSet(entry.key, entry.value);
                }
              } else {
                throw batchErr;
              }
            }
          } else {
            for (const entry of initEntries) {
              await tauri.settingsSet(entry.key, entry.value);
            }
          }

          // NEW-P0-03: 末次异步持久化完成后统一复核会话代次与持久门禁，任一不符立即中止提交
          const latestGate = await fetchGateStatus();
          if (
            sessionEpochRef.current !== startEpoch ||
            !latestGate.exists ||
            (nextEpoch && latestGate.workspaceEpoch !== nextEpoch)
          ) {
            pgp.lockIdentity();
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            throw new Error("创建身份期间会话已锁定或身份状态已变更，操作已中止");
          }

          await pgp.commitUnlockedPrivateKey(decrypted);
          pgpCommitted = true;
          const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
          pqCommitted = true;
          if (sessionEpochRef.current !== startEpoch) {
            pgp.lockIdentity();
            throw new Error("创建身份期间会话已锁定，操作已中止");
          }

          wipeVerifierRawRef.current = wipeVerifier;
          const nextProtection: WipeProtectionStatus = {
            hasWipePassphrase: !!wipeVerifier,
            failedWipeLimit: failLimit,
            failedUnlockCount: 0,
          };
          wipeProtectionRef.current = nextProtection;
          setWipeProtection(nextProtection);

          bundlePgpSigRef.current = sigRes;
          sessionEpochRef.current += 1;
          workspaceEpochRef.current = latestGate.workspaceEpoch || nextEpoch;
          pqMetaRef.current = committedMeta;
          myBundleRef.current = preBundle;
          prekeyLastRotatedAtRef.current = committedMeta.kemCreatedAt || committedMeta.createdAt || Date.now();
          setPrekeyLastRotatedAt(prekeyLastRotatedAtRef.current);
          sessionPassRef.current = opts.passphrase;
          identityRef.current = saved;
          setIdentity(saved);
          setGateStatus(latestGate);
          const createdWriteToken = activateWriteSession();
          unlockedRef.current = true;
          setUnlocked(true);
          readWatermarksRef.current = {};
          readReceiptWatermarksRef.current = {};
          readWatermarksReadyRef.current = true;
          setReadWatermarks({});
          setReadWatermarksReady(true);
          persistReadWatermarksNow({
            startEpoch: sessionEpochRef.current,
            wsEpoch: workspaceEpochRef.current,
            writeToken: createdWriteToken,
          });
          await ensureDeviceIdentity(sessionEpochRef.current);
          void syncActiveProfileMeta({ label: saved.name, fingerprintPrefix: saved.fingerprint.slice(0, 16) });
          void refreshSecurityPosture();
          broadcastWorkspaceEvent("identity-changed", workspaceEpochRef.current);
          if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
          if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
          toast("身份已创建（含双向绑定抗量子密钥）", "success");
        } finally {
          if (!pgpCommitted && decrypted) {
            await pgp.discardLocalPrivateKey(decrypted).catch(() => {});
          }
          if (!pqCommitted && stagedPq) {
            await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
          }
          if (pendingPqRef) {
            await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
          }
          await pgp.discardPendingPrivateKey(gen.privateKey).catch(() => {});
        }
      });
    },
    [activateWriteSession, broadcastWorkspaceEvent, connectRelay, connectSavedRoomEndpoints, demoMode, ensureMyBundlePgpSig, fetchGateStatus, persistReadWatermarksNow, refreshMyBundle, toast, withIdentityLock],
  );

  const importFullBackup = useCallback(
    async (backupJson: string, backupPassphrase: string, legacyPgpPassphrase?: string) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        if (!backupPassphrase) throw new Error("请输入完整备份的解密口令");
        let wrapper: {
          v?: number;
          kind?: string;
          kdf?: string;
          enc?: string;
          iters?: number;
          mKiB?: number;
          t?: number;
          p?: number;
          salt?: string;
          nonce?: string;
          ct?: string;
        };
        try {
          wrapper = JSON.parse(backupJson);
        } catch {
          throw new Error("备份文件不是有效的 JSON");
        }
        // P1-28: 严格校验外层备份版本、算法（支持 Argon2id 与旧版 PBKDF2-SHA256）、KDF 成本边界与字段字节长度
        const isArgon2Backup = wrapper?.enc === "ARGON2ID/XChaCha20-Poly1305" || wrapper?.kdf === ARGON2ID_ALG;
        const isPbkdf2Backup =
          !isArgon2Backup &&
          (wrapper?.enc === undefined || wrapper?.enc === "PBKDF2-SHA256/XChaCha20-Poly1305") &&
          (wrapper?.kdf === undefined || wrapper?.kdf === "PBKDF2-SHA256");
        if (
          !wrapper ||
          wrapper.kind !== "pigeon-full-backup" ||
          (wrapper.v !== 1 && wrapper.v !== 2) ||
          (!isArgon2Backup && !isPbkdf2Backup) ||
          (isArgon2Backup &&
            (wrapper.v !== 2 || wrapper.enc !== "ARGON2ID/XChaCha20-Poly1305" || wrapper.kdf !== ARGON2ID_ALG)) ||
          typeof wrapper.salt !== "string" ||
          typeof wrapper.nonce !== "string" ||
          typeof wrapper.ct !== "string"
        ) {
          throw new Error("不是有效的密鸽完整加密身份备份");
        }
        let iters = 310_000;
        let mKiB = DEFAULT_ARGON2_M_KIB;
        let tCost = DEFAULT_ARGON2_T;
        let pCost = DEFAULT_ARGON2_P;
        if (isArgon2Backup) {
          if (
            typeof wrapper.mKiB !== "number" ||
            !Number.isInteger(wrapper.mKiB) ||
            wrapper.mKiB < MIN_ARGON2_M_KIB ||
            wrapper.mKiB > MAX_ARGON2_M_KIB ||
            typeof wrapper.t !== "number" ||
            !Number.isInteger(wrapper.t) ||
            wrapper.t < MIN_ARGON2_T ||
            wrapper.t > MAX_ARGON2_T ||
            typeof wrapper.p !== "number" ||
            !Number.isInteger(wrapper.p) ||
            wrapper.p < MIN_ARGON2_P ||
            wrapper.p > MAX_ARGON2_P
          ) {
            throw new Error("备份 Argon2id KDF 参数超出安全边界，已拒绝解析");
          }
          mKiB = wrapper.mKiB;
          tCost = wrapper.t;
          pCost = wrapper.p;
        } else {
          iters = wrapper.iters ?? 310_000;
          if (!Number.isInteger(iters) || iters < BACKUP_MIN_ITERS || iters > BACKUP_MAX_ITERS) {
            throw new Error("备份 KDF 迭代参数超出安全边界，已拒绝解析");
          }
        }
        let salt: Uint8Array;
        let nonce: Uint8Array;
        let ct: Uint8Array;
        try {
          salt = unb64(wrapper.salt);
          nonce = unb64(wrapper.nonce);
          ct = unb64(wrapper.ct);
        } catch {
          throw new Error("备份密文字段 Base64 损坏");
        }
        if (salt.byteLength < 8 || salt.byteLength > 64 || nonce.byteLength !== 24 || ct.byteLength < 16) {
          throw new Error("备份加密参数长度非法");
        }

        const key = isArgon2Backup
          ? deriveArgon2idBytes(backupPassphrase, salt, mKiB, tCost, pCost)
          : await deriveBackupKey(backupPassphrase, salt, iters);
        let plainBytes: Uint8Array;
        try {
          plainBytes = aeadDecrypt(key, nonce, ct);
        } catch {
          throw new Error("备份解密口令错误或备份文件已损坏");
        } finally {
          key.fill(0);
        }
        let payload: {
          v?: number;
          kind?: string;
          identity?: Omit<Identity, "pqKeys">;
          keyring?: unknown;
          keyringEnc?: string;
          certs?: Cert[];
          revocations?: Revocation[];
        };
        try {
          payload = JSON.parse(new TextDecoder().decode(plainBytes));
        } catch {
          throw new Error("备份明文负载损坏");
        } finally {
          plainBytes.fill(0);
        }
        // P1-28: 严格校验解密后明文负载的 v 与 kind，禁止缺失版本字段或跨协议负载
        if (!payload || typeof payload !== "object") {
          throw new Error("备份明文负载格式无效");
        }
        if (payload.v !== 1 && payload.v !== 2) {
          throw new Error("备份内层负载缺少有效版本号或版本不受支持");
        }
        // P1-28: 严格对称校验内外层版本号与负载类型（含拒绝外层 v1 + 内层 v2）
        if (payload.v !== wrapper.v) {
          throw new Error("备份内外层版本号不一致，已拒绝恢复");
        }
        if (wrapper.v === 2 && payload.kind !== "pigeon-full-backup-payload") {
          throw new Error("备份内层负载类型与 v2 封装不匹配");
        }
        if (payload.kind !== undefined && payload.kind !== "pigeon-full-backup-payload") {
          throw new Error("备份内层负载类型不合法");
        }
        if (!payload?.identity?.privateKey) {
          throw new Error("备份内容不完整（缺少 PGP 私钥）");
        }
        let pqSourceRef: string;
        let pqOldPass: string;
        if (typeof payload.keyringEnc === "string" && payload.keyringEnc.length > 0) {
          pqSourceRef = payload.keyringEnc;
          pqOldPass = backupPassphrase;
        } else if (payload.keyring && typeof payload.keyring === "object" && !Array.isArray(payload.keyring)) {
          pqSourceRef = JSON.stringify(payload.keyring);
          pqOldPass = "";
        } else {
          throw new Error("备份内容不完整（缺少抗量子密钥环）");
        }

        // P0-05: 优先用备份口令解锁内层 PGP 私钥；若为旧版 v1 独立口令备份且提供了原私钥口令，则无缝兼容恢复
        let rawKey: pgp.ImportedIdentity;
        let innerDecryptPass = payload.identity.hasPassphrase ? backupPassphrase : "";
        try {
          rawKey = await pgp.importIdentity(payload.identity.privateKey, innerDecryptPass);
        } catch {
          if (legacyPgpPassphrase) {
            innerDecryptPass = legacyPgpPassphrase;
            rawKey = await pgp.importIdentity(payload.identity.privateKey, legacyPgpPassphrase);
          } else {
            throw new Error(
              "该旧版备份的内层 PGP 私钥口令与备份口令不同，请在下方补充「原身份口令（仅旧版备份需要）」后重试",
            );
          }
        }
        if (
          payload.identity.fingerprint &&
          normalizeFpr(payload.identity.fingerprint) !== normalizeFpr(rawKey.fingerprint)
        ) {
          await pgp.discardPendingPrivateKey(rawKey.privateKey).catch(() => {});
          throw new Error("备份内 PGP 私钥指纹与记录不一致，已拒绝恢复");
        }

        let finalPrivate: string | null = null;
        let pendingPqRef: string | null = null;
        let decrypted: pgp.LocalPgpKeyHandle | null = null;
        let stagedPq: pqSession.LocalPqHandle | null = null;
        let pgpCommitted = false;
        let pqCommitted = false;
        try {
          finalPrivate = await pgp.changePassphrase(
            rawKey.privateKey,
            rawKey.hasPassphrase ? innerDecryptPass : "",
            backupPassphrase,
          );
          const pqReprot = await pqSession.reprotectPqKeyring(pqSourceRef, pqOldPass, backupPassphrase);
          pendingPqRef = pqReprot.pqKeysRef;
          const restored: Identity = {
            name: payload.identity.name || rawKey.name || "我的身份",
            email: payload.identity.email || rawKey.email,
            publicKey: rawKey.publicKey,
            privateKey: finalPrivate,
            fingerprint: normalizeFpr(rawKey.fingerprint),
            curve: payload.identity.curve || "curve25519",
            hasPassphrase: true,
            pqKeys: pqReprot.pqKeysRef,
            revokedAt: payload.identity.revokedAt ?? null,
            createdAt: payload.identity.createdAt ?? Date.now(),
          };
          // P0-05 & P1-02: 全程使用局部句柄完成解密与交叉签名，绝不提前解锁全局 PGP/PQ；随后强制单事务原子落库
          decrypted = await pgp.decryptPrivateKeyLocal(restored.privateKey, backupPassphrase);
          stagedPq = await pqSession.stageUnprotectPqKeyring(pqReprot.pqKeysRef, backupPassphrase);
          const sigRes = await ensureMyBundlePgpSig(restored, pqReprot.meta, decrypted);
          const certs = Array.isArray(payload.certs) ? payload.certs : [];
          const revs = Array.isArray(payload.revocations) ? payload.revocations : [];
          const preBundle = await refreshMyBundle(stagedPq, {
            id: restored,
            meta: pqReprot.meta,
            certs,
            revocations: revs,
            pgpSig: sigRes,
          });
          const primaryVerifier = await createPrimaryPassphraseVerifier(backupPassphrase);
          if (sessionEpochRef.current !== startEpoch) {
            throw new Error("恢复备份期间会话已被锁定，操作已中止");
          }
          const settingsEntries = [
            { key: "myCerts", value: JSON.stringify(certs) },
            { key: "myRevocations", value: JSON.stringify(revs) },
            { key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier },
          ];
          const atomic = await tauri.restoreFullBackupAtomic(restored, settingsEntries);
          const saved = atomic.identity;
          const nextEpoch = atomic.workspaceEpoch;

          // NEW-P0-03: 末次异步持久化完成后统一复核会话代次与持久门禁
          const latestGate = await fetchGateStatus();
          if (
            sessionEpochRef.current !== startEpoch ||
            !latestGate.exists ||
            (nextEpoch && latestGate.workspaceEpoch !== nextEpoch)
          ) {
            pgp.lockIdentity();
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            throw new Error("恢复备份期间会话已锁定或身份状态已变更，操作已中止");
          }
          // 原子持久化全部完成后一次性提交全局解锁态（绝无半提交或未清理 PGP/PQ 泄漏）
          await pgp.commitUnlockedPrivateKey(decrypted);
          pgpCommitted = true;
          const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
          pqCommitted = true;
          if (sessionEpochRef.current !== startEpoch) {
            pgp.lockIdentity();
            throw new Error("恢复备份期间会话已锁定，操作已中止");
          }
          bundlePgpSigRef.current = sigRes;
          myCertsRef.current = certs;
          myRevocationsRef.current = revs;
          setMyCerts(certs);
          setMyRevocations(revs);
          sessionEpochRef.current += 1;
          workspaceEpochRef.current = latestGate.workspaceEpoch || nextEpoch;
          pqMetaRef.current = committedMeta;
          myBundleRef.current = preBundle;
          prekeyLastRotatedAtRef.current = committedMeta.kemCreatedAt || committedMeta.createdAt || Date.now();
          setPrekeyLastRotatedAt(prekeyLastRotatedAtRef.current);
          sessionPassRef.current = backupPassphrase;
          identityRef.current = saved;
          setIdentity(saved);
          setGateStatus(latestGate);
          const backupWriteToken = activateWriteSession();
          unlockedRef.current = true;
          setUnlocked(true);
          readWatermarksRef.current = {};
          readReceiptWatermarksRef.current = {};
          readWatermarksReadyRef.current = true;
          setReadWatermarks({});
          setReadWatermarksReady(true);
          persistReadWatermarksNow({
            startEpoch: sessionEpochRef.current,
            wsEpoch: workspaceEpochRef.current,
            writeToken: backupWriteToken,
          });
          void syncActiveProfileMeta({ label: saved.name, fingerprintPrefix: saved.fingerprint.slice(0, 16) });
          void refreshSecurityPosture();
          broadcastWorkspaceEvent("identity-changed", workspaceEpochRef.current);
          if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
          if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
          toast("完整身份备份已恢复（PGP + 抗量子身份锚 + 证书链）", "success");
        } finally {
          if (!pgpCommitted && decrypted) {
            await pgp.discardLocalPrivateKey(decrypted).catch(() => {});
          }
          if (!pqCommitted && stagedPq) {
            await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
          }
          if (pendingPqRef) {
            await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
          }
          await pgp.discardPendingPrivateKey(rawKey.privateKey).catch(() => {});
          if (finalPrivate) {
            await pgp.discardPendingPrivateKey(finalPrivate).catch(() => {});
          }
        }
      });
    },
    [
      activateWriteSession,
      broadcastWorkspaceEvent,
      connectRelay,
      connectSavedRoomEndpoints,
      demoMode,
      ensureMyBundlePgpSig,
      fetchGateStatus,
      persistReadWatermarksNow,
      refreshMyBundle,
      toast,
      withIdentityLock,
    ],
  );

  const importIdentityFlow = useCallback(
    async (armored: string, passphrase: string, newLocalPassphrase?: string) => {
      const trimmed = armored.trim();
      // 支持直接在导入入口粘贴完整加密身份备份 JSON（P1-12, P0-05）
      if (trimmed.startsWith("{") && trimmed.includes('"pigeon-full-backup"')) {
        await importFullBackup(trimmed, passphrase, newLocalPassphrase);
        return;
      }

      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const imp = await pgp.importIdentity(trimmed, passphrase);
        // P1-03: 区分“原私钥解密口令”与“新本机锁定口令”；若设置了新本机口令则强制 ≥6 位并同步保护 PGP+PQ 两层
        const targetLocalPass =
          newLocalPassphrase !== undefined && newLocalPassphrase.length > 0
            ? newLocalPassphrase
            : passphrase;
        if (targetLocalPass.length > 0 && targetLocalPass.length < 6) {
          throw new Error("本机访问口令至少需要 6 位字符");
        }
        let finalPrivateKey = imp.privateKey;
        let finalHasPassphrase = imp.hasPassphrase;
        if (targetLocalPass.length > 0 && (!imp.hasPassphrase || targetLocalPass !== passphrase)) {
          finalPrivateKey = await pgp.changePassphrase(
            imp.privateKey,
            imp.hasPassphrase ? passphrase : "",
            targetLocalPass,
          );
          finalHasPassphrase = true;
        }

        const id: Identity = {
          name: imp.name || "我的身份",
          email: imp.email,
          publicKey: imp.publicKey,
          privateKey: finalPrivateKey,
          fingerprint: normalizeFpr(imp.fingerprint),
          curve: "curve25519",
          hasPassphrase: finalHasPassphrase,
          createdAt: Date.now(),
        };
        const effectivePass = finalHasPassphrase ? targetLocalPass : "";
        let decrypted: pgp.LocalPgpKeyHandle | null = null;
        let stagedPq: pqSession.LocalPqHandle | null = null;
        let pendingPqRef: string | null = null;
        let pgpCommitted = false;
        let pqCommitted = false;
        try {
          const createdPq = await pqSession.createProtectedKeyring(effectivePass);
          pendingPqRef = createdPq.pqKeysRef;
          decrypted = await pgp.decryptPrivateKeyLocal(id.privateKey, effectivePass);
          stagedPq = await pqSession.stageUnprotectPqKeyring(createdPq.pqKeysRef, effectivePass);
          const sigRes = await ensureMyBundlePgpSig(id, createdPq.meta, decrypted);
          const preBundle = await refreshMyBundle(stagedPq, {
            id,
            meta: createdPq.meta,
            certs: [],
            revocations: [],
            pgpSig: sigRes,
          });
          const primaryVerifier = effectivePass ? await createPrimaryPassphraseVerifier(effectivePass) : "";
          if (sessionEpochRef.current !== startEpoch) {
            throw new Error("导入身份期间会话已被锁定，操作已中止");
          }
          let saved: Identity;
          let nextEpoch = "";
          try {
            const res = await tauri.identityCreateIfEmpty({ ...id, pqKeys: createdPq.pqKeysRef });
            saved = res.identity;
            nextEpoch = res.workspaceEpoch;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/unknown|unsupported|未实现|未知/i.test(msg)) {
              saved = await tauri.identitySave({ ...id, pqKeys: createdPq.pqKeysRef });
            } else {
              throw err;
            }
          }
          // NEW-P0-03: 绑定工作区代次写入独立主口令校验证明，防止并发替换工作区时串写
          if (!nextEpoch) {
            nextEpoch = (await fetchGateStatus()).workspaceEpoch;
          }
          if (nextEpoch) {
            try {
              await tauri.settingsBatchSetGuarded(
                [{ key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier }],
                nextEpoch,
                false,
              );
            } catch (batchErr) {
              const msg = batchErr instanceof Error ? batchErr.message : String(batchErr);
              if (/unknown|unsupported|未实现|未知/i.test(msg)) {
                await tauri.settingsSet(PRIMARY_PASSPHRASE_VERIFIER_KEY, primaryVerifier);
              } else {
                throw batchErr;
              }
            }
          } else {
            await tauri.settingsSet(PRIMARY_PASSPHRASE_VERIFIER_KEY, primaryVerifier);
          }

          // NEW-P0-03: 末次异步持久化完成后统一复核会话代次与持久门禁
          const latestGate = await fetchGateStatus();
          if (
            sessionEpochRef.current !== startEpoch ||
            !latestGate.exists ||
            (nextEpoch && latestGate.workspaceEpoch !== nextEpoch)
          ) {
            pgp.lockIdentity();
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            throw new Error("导入身份期间会话已锁定或身份状态已变更，操作已中止");
          }

          await pgp.commitUnlockedPrivateKey(decrypted);
          pgpCommitted = true;
          const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
          pqCommitted = true;
          if (sessionEpochRef.current !== startEpoch) {
            pgp.lockIdentity();
            throw new Error("导入身份期间会话已锁定，操作已中止");
          }
          bundlePgpSigRef.current = sigRes;
          sessionEpochRef.current += 1;
          workspaceEpochRef.current = latestGate.workspaceEpoch || nextEpoch;
          pqMetaRef.current = committedMeta;
          myBundleRef.current = preBundle;
          prekeyLastRotatedAtRef.current = committedMeta.kemCreatedAt || committedMeta.createdAt || Date.now();
          setPrekeyLastRotatedAt(prekeyLastRotatedAtRef.current);
          sessionPassRef.current = effectivePass;
          identityRef.current = saved;
          setIdentity(saved);
          setGateStatus(latestGate);
          const importedWriteToken = activateWriteSession();
          unlockedRef.current = true;
          setUnlocked(true);
          readWatermarksRef.current = {};
          readWatermarksReadyRef.current = true;
          setReadWatermarks({});
          setReadWatermarksReady(true);
          persistReadWatermarksNow({
            startEpoch: sessionEpochRef.current,
            wsEpoch: workspaceEpochRef.current,
            writeToken: importedWriteToken,
          });
          await ensureDeviceIdentity(sessionEpochRef.current);
          void syncActiveProfileMeta({ label: saved.name, fingerprintPrefix: saved.fingerprint.slice(0, 16) });
          void refreshSecurityPosture();
          broadcastWorkspaceEvent("identity-changed", workspaceEpochRef.current);
          if (!demoMode && relayUrlRef.current) connectRelay(relayUrlRef.current);
          if (!demoMode && roomEndpointsRef.current.length > 0) connectSavedRoomEndpoints();
          toast("身份已导入（已生成双向绑定抗量子密钥）", "success");
        } finally {
          if (!pgpCommitted && decrypted) {
            await pgp.discardLocalPrivateKey(decrypted).catch(() => {});
          }
          if (!pqCommitted && stagedPq) {
            await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
          }
          if (pendingPqRef) {
            await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
          }
          await pgp.discardPendingPrivateKey(imp.privateKey).catch(() => {});
          if (finalPrivateKey !== imp.privateKey) {
            await pgp.discardPendingPrivateKey(finalPrivateKey).catch(() => {});
          }
        }
      });
    },
    [
      activateWriteSession,
      broadcastWorkspaceEvent,
      connectRelay,
      connectSavedRoomEndpoints,
      demoMode,
      ensureMyBundlePgpSig,
      fetchGateStatus,
      importFullBackup,
      persistReadWatermarksNow,
      refreshMyBundle,
      toast,
      withIdentityLock,
    ],
  );

  /** 触发数据保护抹除：覆写并彻底销毁本地真实私钥、消息、联系人与附件，并生成具备真实可用公钥与真实密文块的日常工作区（P0-06, P0-07, P1-04） */
  const executeSecureWipeAndResetInternal = useCallback(
    async (enteredPassphrase: string, expectedEpoch?: string, expectedFingerprint?: string) => {
      const targetFingerprint = expectedFingerprint
        ? normalizeFpr(expectedFingerprint)
        : identityRef.current?.fingerprint
          ? normalizeFpr(identityRef.current.fingerprint)
          : undefined;
      lockInternal(false);
      const postLockEpoch = sessionEpochRef.current;
      const assertResetNotCancelled = () => {
        if (sessionEpochRef.current !== postLockEpoch) {
          throw new UnlockCancelledError("重置过程中会话已被锁定，操作已中止");
        }
      };
      endpointManagerRef.current = null;
      pendingAddsRef.current.clear();

      // P0-07 & NEW3-P0-02: 先清理全部会话令牌并广播其他窗口失效，再独立执行带代次校验的数据库与附件清理；
      // 严禁回退到无代次保护的 wipeAll()，失败时持久化绑定目标代次与指纹的待重试记录
      const tokenRes = clearAllStoredTokens(activeProfileIdRef.current);
      broadcastWorkspaceEvent("wipe");
      const shredErrors: string[] = [];
      if (!tokenRes.ok && tokenRes.error) shredErrors.push(`令牌清理异常: ${tokenRes.error}`);
      try {
        await tauri.secureShredAll(expectedEpoch || undefined);
      } catch (e1) {
        const msg1 = e1 instanceof Error ? e1.message : String(e1);
        if (/会话中发生变更|epoch/i.test(msg1)) {
          throw new Error(`自动清理已取消（身份已在其他窗口发生变更）：${msg1}`);
        }
        if (/unknown|unsupported|未实现|未知/i.test(msg1)) {
          try {
            await tauri.wipeAll(expectedEpoch || undefined);
          } catch (e2) {
            shredErrors.push(`回退清空异常: ${e2 instanceof Error ? e2.message : String(e2)}`);
          }
        } else {
          shredErrors.push(`安全清理异常: ${msg1}`);
        }
      }
      const pendingKey = scopedProfileLsKey(PENDING_WIPE_RETRY_KEY, activeProfileIdRef.current);
      if (shredErrors.length > 0) {
        // P0-07 & NEW3-P0-02: 清理未完全成功时绝不把门禁置空滑入新建页，而是持久化绑定目标代次/指纹的恢复记录
        const errMsg = `数据清理未完全通过校验（请检查磁盘权限后重试）：${shredErrors.join("；")}`;
        try {
          if (typeof localStorage !== "undefined") {
            localStorage.setItem(
              pendingKey,
              JSON.stringify({
                message: errMsg,
                targetEpoch: expectedEpoch || undefined,
                targetFingerprint,
              } satisfies PendingWipeRetryRecord),
            );
          }
        } catch {
          // 忽略
        }
        setInitError(errMsg);
        setInitState("error");
        throw new Error(errMsg);
      }
      try {
        if (typeof localStorage !== "undefined") localStorage.removeItem(pendingKey);
      } catch {
        // 忽略
      }

      assertResetNotCancelled();
      wipeVerifierRawRef.current = null;
      const clearedProtection: WipeProtectionStatus = { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 };
      wipeProtectionRef.current = clearedProtection;
      setWipeProtection(clearedProtection);
      setSettingsState(DEFAULT_SETTINGS);
      relayUrlRef.current = "";
      relaySecretRef.current = "";
      relayConnGenRef.current += 1;
      relayExplicitDiscoverableRef.current = null;
      relayVisibilityMapRef.current.clear();
      relayHiddenRef.current = false;
      setRelayUrl("");
      setRelaySecret("");
      setRelayConnGen(relayConnGenRef.current);
      setRelayHiddenState(false);
      setRelayServerHidden(null);
      setRelayDirectoryEnabled(null);
      setRelayVisibilityBusy(false);
      setRelayVisibilityMap({});
      pushWebhookUrlRef.current = "";
      pushWebhookKindRef.current = "bark";
      pushWebhookSyncedRelayUrlRef.current = "";
      serverPushEnabledRef.current = false;
      setPushWebhookUrl("");
      setPushWebhookKind("bark");
      setPushWakeupSupported(false);
      setPushWakeupEnabledOnServer(false);
      setRelayBlobBypass({ enabled: false, maxBytes: 0 });
      setRelayQueueStats(null);
      readReceiptWatermarksRef.current = {};
      sentReadReceiptMsgIdsRef.current.clear();
      pendingReadReceiptsRef.current.clear();
      if (readReceiptTimerRef.current) {
        clearTimeout(readReceiptTimerRef.current);
        readReceiptTimerRef.current = null;
      }
      setRelayError(null);

      const seed = generateMundaneWorkspaceSeed();
      const effectivePass = enteredPassphrase.length >= 6 ? enteredPassphrase : toHex(randomSeed(12));
      const gen = await pgp.generateIdentity({
        name: seed.ownerName,
        email: seed.ownerEmail,
        passphrase: effectivePass,
        curve: "curve25519",
      });
      let decryptedOwner: pgp.LocalPgpKeyHandle | null = null;
      let stagedPq: pqSession.LocalPqHandle | null = null;
      let pendingPqRef: string | null = null;
      let ownerCommitted = false;
      let pqCommitted = false;
      const peerHandlesToCleanup: string[] = [];
      try {
        assertResetNotCancelled();
        const now = Date.now();
        const createdPq = await pqSession.createProtectedKeyring(effectivePass);
        pendingPqRef = createdPq.pqKeysRef;
        assertResetNotCancelled();
        const resetIdentity: Identity = {
          name: seed.ownerName,
          email: seed.ownerEmail,
          publicKey: gen.publicKey,
          privateKey: gen.privateKey,
          fingerprint: normalizeFpr(gen.fingerprint),
          curve: "curve25519",
          hasPassphrase: true,
          pqKeys: createdPq.pqKeysRef,
          createdAt: now - 14 * 24 * 3600_000,
        };
        decryptedOwner = await pgp.decryptPrivateKeyLocal(resetIdentity.privateKey, effectivePass);
        assertResetNotCancelled();
        stagedPq = await pqSession.stageUnprotectPqKeyring(createdPq.pqKeysRef, effectivePass);
        assertResetNotCancelled();
        const sigRes = await ensureMyBundlePgpSig(resetIdentity, createdPq.meta, decryptedOwner);
        assertResetNotCancelled();
        const primaryVerifier = await createPrimaryPassphraseVerifier(effectivePass);
        assertResetNotCancelled();

        // R2-P1-01 & A02 & A12: 先在内存中完成全部模板联系人密钥生成与消息加密（零提前落盘），
        // 每次 await 后复核取消代次，全部就绪后再通过单事务 commitReplacementWorkspaceAtomic 一次性原子落盘！
        const preparedContacts: ReplacementContactInput[] = [];
        for (let i = 0; i < seed.contacts.length; i++) {
          assertResetNotCancelled();
          const tpl = seed.contacts[i];
          const pk = await pgp.generateIdentity({ name: tpl.name, email: "" });
          peerHandlesToCleanup.push(pk.privateKey);
          assertResetNotCancelled();
          const peerFpr = normalizeFpr(pk.fingerprint);
          const decryptedPeer = await pgp.decryptPrivateKeyLocal(pk.privateKey, "");
          try {
            assertResetNotCancelled();
            const preparedMessages: ReplacementMessageInput[] = [];
            for (const m of tpl.messages) {
              assertResetNotCancelled();
              const msgId = randomMsgId();
              const createdAt = now - m.minsAgo * 60_000;
              const ct =
                m.direction === "out"
                  ? await pgp.encryptAndSignWithKey(
                      pgp.encodePgpContext({
                        text: m.body,
                        from: resetIdentity.fingerprint,
                        msgId,
                        recipients: [peerFpr],
                        ts: createdAt,
                      }),
                      pk.publicKey,
                      decryptedOwner,
                    )
                  : await pgp.encryptAndSignWithKey(
                      pgp.encodePgpContext({
                        text: m.body,
                        from: peerFpr,
                        msgId,
                        recipients: [resetIdentity.fingerprint],
                        ts: createdAt,
                      }),
                      resetIdentity.publicKey,
                      decryptedPeer,
                    );
              assertResetNotCancelled();
              const blocks = splitMessage(ct, { chunkSize: DEFAULT_SETTINGS.blockSize, msgId }).map((b) => b.text);
              const encBody = await encryptMessageBody(m.body, stagedPq);
              assertResetNotCancelled();
              preparedMessages.push({
                direction: m.direction,
                body: encBody,
                msgId,
                blocks,
                signatureOk: true,
                status: m.direction === "out" ? "sent" : "local",
                senderFpr: m.direction === "out" ? resetIdentity.fingerprint : peerFpr,
                createdAt,
              });
            }
            preparedContacts.push({
              name: tpl.name,
              publicKey: pk.publicKey,
              fingerprint: peerFpr,
              verified: false,
              createdAt: now - tpl.createdMinsAgo * 60_000,
              messages: preparedMessages,
            });
          } finally {
            await pgp.discardLocalPrivateKey(decryptedPeer).catch(() => {});
            await pgp.discardPendingPrivateKey(pk.privateKey).catch(() => {});
          }
        }

        // 单事务原子提交新身份 + 主口令验证器 + 全部联系人与消息（任一环节失败或提前取消均留下 0 行）
        assertResetNotCancelled();
        const committedWorkspace = await tauri.commitReplacementWorkspaceAtomic(
          resetIdentity,
          [{ key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier }],
          preparedContacts,
          "__EMPTY__",
        );
        const savedIdentity = committedWorkspace.identity;
        assertResetNotCancelled();
        const gate = await fetchGateStatus();
        assertResetNotCancelled();
        const prep = await prepareUnlockedWorkspace(stagedPq, gate.workspaceEpoch, postLockEpoch, assertResetNotCancelled);
        assertResetNotCancelled();
        const preBundle = await refreshMyBundle(stagedPq, {
          id: savedIdentity,
          meta: createdPq.meta,
          certs: prep.loadedCerts,
          revocations: prep.loadedRevs,
          pgpSig: sigRes,
        });
        assertResetNotCancelled();
        const latestGate = await fetchGateStatus();
        // NEW-P0-03: 末次异步持久化完成后统一复核会话代次与持久门禁
        if (
          sessionEpochRef.current !== postLockEpoch ||
          !latestGate.exists ||
          (gate.workspaceEpoch && latestGate.workspaceEpoch !== gate.workspaceEpoch)
        ) {
          pgp.lockIdentity();
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          return;
        }
        await pgp.commitUnlockedPrivateKey(decryptedOwner);
        ownerCommitted = true;
        const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
        pqCommitted = true;
        if (sessionEpochRef.current !== postLockEpoch) {
          pgp.lockIdentity();
          return;
        }
        bundlePgpSigRef.current = sigRes;
        workspaceEpochRef.current = latestGate.workspaceEpoch;
        pqMetaRef.current = committedMeta;
        myBundleRef.current = preBundle;
        sessionPassRef.current = effectivePass;
        identityRef.current = savedIdentity;
        setIdentity(savedIdentity);
        setGateStatus(latestGate);
        const writeToken = activateWriteSession();
        unlockedRef.current = true;
        setUnlocked(true);
        commitPreparedWorkspace(prep, postLockEpoch, writeToken);
        void syncActiveProfileMeta({
          label: savedIdentity.name,
          fingerprintPrefix: savedIdentity.fingerprint.slice(0, 16),
        });
        void refreshSecurityPosture();
        broadcastWorkspaceEvent("identity-changed", latestGate.workspaceEpoch);
      } finally {
        if (!ownerCommitted && decryptedOwner) {
          await pgp.discardLocalPrivateKey(decryptedOwner).catch(() => {});
        }
        if (!pqCommitted && stagedPq) {
          await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
        }
        if (pendingPqRef) {
          await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
        }
        await pgp.discardPendingPrivateKey(gen.privateKey).catch(() => {});
        for (const h of peerHandlesToCleanup) {
          await pgp.discardPendingPrivateKey(h).catch(() => {});
        }
      }
    },
    [
      activateWriteSession,
      broadcastWorkspaceEvent,
      commitPreparedWorkspace,
      encryptMessageBody,
      ensureMyBundlePgpSig,
      fetchGateStatus,
      lockInternal,
      prepareUnlockedWorkspace,
      refreshMyBundle,
    ],
  );

  const unlock = useCallback(
    async (passphrase: string) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const assertUnlockNotCancelled = () => {
          if (sessionEpochRef.current !== startEpoch) {
            throw new UnlockCancelledError("解锁过程中会话已被锁定，操作已中止");
          }
        };
        // P0-08 & P1-01 & P0-01: 每次解锁直接从存储重新读取权威身份、门禁、独立主口令证明与保护配置
        const [gate, current, freshWipeRaw, freshLimitRaw, freshPrimaryRaw] = await Promise.all([
          fetchGateStatus(),
          tauri.identityGet(),
          tauri.settingsGet(WIPE_VERIFIER_KEY),
          tauri.settingsGet(FAILED_WIPE_LIMIT_KEY),
          tauri.settingsGet(PRIMARY_PASSPHRASE_VERIFIER_KEY),
        ]);
        assertUnlockNotCancelled();
        workspaceEpochRef.current = gate.workspaceEpoch;
        setGateStatus(gate);
        wipeVerifierRawRef.current = freshWipeRaw;
        const activeLimit = parseFailedWipeLimit(freshLimitRaw);

        if (!current) {
          lockInternal(false);
          setGateStatus({ exists: false, hasPassphrase: false, workspaceEpoch: gate.workspaceEpoch });
          throw new Error("本机身份已不存在或已在其他窗口被清理");
        }

        // 1. 先检查备用抹除口令（P0-03 & P1-28 & P1-01）：
        //    - 主口令证明（primary_pass_verifier_v1）与可选备用抹除验证器（wipe_pass_verifier_v1）在错误口令计数策略上相互独立：
        //      (a) primary_pass_verifier_v1 损坏/不可判定时，必须暂停输错计数递增与自动抹除（P0-01）；
        //      (b) 仅 wipe_pass_verifier_v1 损坏且主口令证明完好并明确判定 mismatch 时，正常输错阈值计数照常进行（防止破坏可选备用记录削弱暴力破解防护）；
        //      (c) 输入正确主口令时，即使 wipe_pass_verifier_v1 损坏也正常解锁并显式提示用户重新配置。
        //    - 命中备用抹除口令时，优先以独立主口令证明、PGP 主私钥与 PQ 密钥环交叉核对；主私钥或独立主口令证明受损/状态不明时绝不触发抹除！
        let clearCollidingWipeVerifier = false;
        let wipeVerifierCorrupted = false;
        const primaryInspection = inspectWipeVerifier(freshPrimaryRaw);
        if (freshWipeRaw) {
          const wipeOutcome = await verifyWipePassphraseDetailed(passphrase, freshWipeRaw);
          assertUnlockNotCancelled();
          if (wipeOutcome.status === "corrupted") {
            wipeVerifierCorrupted = true;
          } else if (wipeOutcome.status === "match") {
            let alsoValidPrimary = false;
            let primaryUncertainOrCorrupted = false;
            const primaryOutcome = await verifyPrimaryPassphraseDetailed(passphrase, freshPrimaryRaw);
            assertUnlockNotCancelled();
            if (primaryOutcome.status === "match") {
              alsoValidPrimary = true;
            } else {
              if (primaryOutcome.status === "corrupted") {
                primaryUncertainOrCorrupted = true;
              }
              try {
                await pgp.verifyPassphraseLocal(current.privateKey, passphrase);
                assertUnlockNotCancelled();
                alsoValidPrimary = true;
                primaryUncertainOrCorrupted = false;
              } catch (priErr) {
                assertUnlockNotCancelled();
                if (!pgp.isPassphraseMismatchError(priErr)) {
                  primaryUncertainOrCorrupted = true;
                } else if (current.pqKeys) {
                  try {
                    await pqSession.verifyPqPassphraseLocal(current.pqKeys, passphrase);
                    assertUnlockNotCancelled();
                    alsoValidPrimary = true;
                    primaryUncertainOrCorrupted = false;
                  } catch (pqErr) {
                    assertUnlockNotCancelled();
                    if (!(pqErr instanceof KeyringPassphraseError)) {
                      primaryUncertainOrCorrupted = true;
                    }
                  }
                }
              }
            }
            assertUnlockNotCancelled();
            if (!alsoValidPrimary && !primaryUncertainOrCorrupted && primaryOutcome.status !== "mismatch" && !current.pqKeys) {
              primaryUncertainOrCorrupted = true;
            }
            if (primaryUncertainOrCorrupted) {
              throw new pgp.KeyringCorruptedError("主私钥或独立主口令校验记录异常，无法核验口令冲突，已中止自动重置");
            }
            if (!alsoValidPrimary) {
              assertUnlockNotCancelled();
              await executeSecureWipeAndResetInternal(
                passphrase,
                gate.workspaceEpoch || undefined,
                normalizeFpr(current.fingerprint),
              );
              return;
            }
            clearCollidingWipeVerifier = true;
          }
        }

        // 2. 第一阶段仅校验 PGP 主口令（纯局部对象，绝不提前写入全局解锁态）
        let decryptedPgp;
        try {
          assertUnlockNotCancelled();
          decryptedPgp = await pgp.decryptPrivateKeyLocal(current.privateKey, passphrase);
          assertUnlockNotCancelled();
        } catch (e) {
          // A01: 解锁等待期间若已被锁定或重载，严禁解释口令不匹配、严禁递增失败计数、严禁触发重置！
          if (pgp.isStaleUnlockSessionError(e) || e instanceof UnlockCancelledError || sessionEpochRef.current !== startEpoch) {
            throw new UnlockCancelledError("解锁过程中会话已被锁定，操作已中止");
          }
          // P0-01 & P1-01: 受损私钥包校验失败也会报口令不匹配；先以独立主口令证明及 PQ 密钥环交叉复核
          if (pgp.isPassphraseMismatchError(e)) {
            const primaryOutcome = await verifyPrimaryPassphraseDetailed(passphrase, freshPrimaryRaw);
            assertUnlockNotCancelled();
            const provedByPrimary = primaryOutcome.status === "match";
            let provedByPq = false;
            let pqCorrupted = false;
            if (!provedByPrimary && current.pqKeys) {
              try {
                await pqSession.verifyPqPassphraseLocal(current.pqKeys, passphrase);
                assertUnlockNotCancelled();
                provedByPq = true;
              } catch (pqErr) {
                assertUnlockNotCancelled();
                if (!(pqErr instanceof KeyringPassphraseError)) {
                  pqCorrupted = true;
                }
              }
            }
            assertUnlockNotCancelled();
            if (provedByPrimary || provedByPq) {
              throw new pgp.KeyringCorruptedError(
                "主口令校验通过，但本地 PGP 私钥数据已损坏，无法解密（未计入输错次数，也未触发自动重置）",
              );
            }
            if (primaryOutcome.status === "corrupted" || pqCorrupted) {
              throw new pgp.KeyringCorruptedError(
                "独立主口令校验记录或抗量子密钥环已损坏，无法区分口令错误与数据损坏，已暂停输错计数与自动重置",
              );
            }
          }
          assertUnlockNotCancelled();
          if (pgp.isPassphraseMismatchError(e) && activeLimit > 0) {
            if (primaryInspection.state !== "valid" && !current.pqKeys) {
              throw new pgp.PassphraseMismatchError(
                "口令校验未通过（当前身份缺少独立主口令校验锚点，为防私钥损坏误判已暂停自动计数）",
              );
            }
            assertUnlockNotCancelled();
            let count = 0;
            let reachedLimit = false;
            let incEpoch = gate.workspaceEpoch;
            try {
              const inc = await tauri.failedUnlockIncrement(activeLimit, gate.workspaceEpoch || undefined);
              count = inc.count;
              reachedLimit = inc.reachedLimit;
              if (inc.workspaceEpoch) incEpoch = inc.workspaceEpoch;
            } catch (incErr) {
              assertUnlockNotCancelled();
              const msg = incErr instanceof Error ? incErr.message : String(incErr);
              if (/unknown|unsupported|未实现|未知/i.test(msg)) {
                const rawCur = await tauri.settingsGet(FAILED_UNLOCK_COUNT_KEY);
                assertUnlockNotCancelled();
                count = parseFailedUnlockCount(rawCur) + 1;
                await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, String(count));
                reachedLimit = count >= activeLimit;
              } else {
                throw new Error(`口令不正确，且写入安全计数失败：${msg}`);
              }
            }
            assertUnlockNotCancelled();
            const nextProt: WipeProtectionStatus = {
              hasWipePassphrase: !!parseWipeVerifier(freshWipeRaw),
              failedWipeLimit: activeLimit,
              failedUnlockCount: count,
            };
            wipeProtectionRef.current = nextProt;
            setWipeProtection(nextProt);
            if (reachedLimit) {
              assertUnlockNotCancelled();
              await executeSecureWipeAndResetInternal(
                passphrase,
                incEpoch || undefined,
                normalizeFpr(current.fingerprint),
              );
              return;
            }
            const remaining = activeLimit - count;
            throw new pgp.PassphraseMismatchError(`口令不正确（再输错 ${remaining} 次将自动清理本机全部数据）`);
          }
          throw e;
        }

        // 3. 第二阶段：PGP 主口令已通过。全部准备工作在局部对象完成，每次 await 后与任何持久化写入前均复核会话代次（NEW-P0-03, P0-01, P0-08, P1-02, NEW-P2-01, R3-P2-01）
        let activeId = current;
        let expectedWsEpoch = gate.workspaceEpoch;
        let stagedPq: pqSession.LocalPqHandle | null = null;
        let pendingPqRef: string | null = null;
        let pgpCommitted = false;
        let pqCommitted = false;
        try {
          assertUnlockNotCancelled();
          if (current.pqKeys) {
            stagedPq = await pqSession.stageUnprotectPqKeyring(current.pqKeys, passphrase);
          } else {
            const createdPq = await pqSession.createProtectedKeyring(passphrase);
            pendingPqRef = createdPq.pqKeysRef;
            assertUnlockNotCancelled();
            activeId = await tauri.identitySave({ ...current, pqKeys: createdPq.pqKeysRef }, expectedWsEpoch || undefined);
            expectedWsEpoch = (await fetchGateStatus()).workspaceEpoch;
            assertUnlockNotCancelled();
            stagedPq = await pqSession.stageUnprotectPqKeyring(createdPq.pqKeysRef, passphrase);
          }
          assertUnlockNotCancelled();
          const sigRes = await ensureMyBundlePgpSig(activeId, stagedPq.meta, decryptedPgp);
          assertUnlockNotCancelled();
          const prep = await prepareUnlockedWorkspace(stagedPq, expectedWsEpoch, startEpoch, assertUnlockNotCancelled);
          assertUnlockNotCancelled();
          const preBundle = await refreshMyBundle(stagedPq, {
            id: activeId,
            meta: stagedPq.meta,
            certs: prep.loadedCerts,
            revocations: prep.loadedRevs,
            pgpSig: sigRes,
          });
          assertUnlockNotCancelled();

          // P0-08: 原子重置失败计数并同步推进工作区代次（使同代次挂起的旧抹除决定立即失效，跨窗口变更直接中止解锁）
          try {
            const rst = await tauri.failedUnlockReset(expectedWsEpoch || undefined);
            if (rst?.workspaceEpoch) {
              expectedWsEpoch = rst.workspaceEpoch;
            }
          } catch (rstErr) {
            const msg = rstErr instanceof Error ? rstErr.message : String(rstErr);
            if (/unknown|unsupported|未实现|未知/i.test(msg)) {
              assertUnlockNotCancelled();
              await tauri.settingsSet(FAILED_UNLOCK_COUNT_KEY, "0");
            } else {
              throw rstErr;
            }
          }
          assertUnlockNotCancelled();

          // P0-01 & P0-03 & NEW-P2-01: 按需清除冲突的备用口令验证器或补齐/修复独立主口令校验证明
          // （严禁吞掉代次冲突错误；每次 KDF/await 返回后及任何写盘前都必须复核会话代次，避免已取消的解锁晚到写盘）
          const postSettingsBatch: Array<{ key: string; value: string }> = [];
          if (clearCollidingWipeVerifier) {
            postSettingsBatch.push({ key: WIPE_VERIFIER_KEY, value: "" });
          }
          if (passphrase && primaryInspection.state !== "valid") {
            const repairedPrimary = await createPrimaryPassphraseVerifier(passphrase);
            assertUnlockNotCancelled();
            postSettingsBatch.push({
              key: PRIMARY_PASSPHRASE_VERIFIER_KEY,
              value: repairedPrimary,
            });
          }
          if (postSettingsBatch.length > 0) {
            assertUnlockNotCancelled();
            try {
              const res = await tauri.settingsBatchSetGuarded(
                postSettingsBatch,
                expectedWsEpoch,
                clearCollidingWipeVerifier,
              );
              expectedWsEpoch = res.workspaceEpoch;
            } catch (batchErr) {
              const msg = batchErr instanceof Error ? batchErr.message : String(batchErr);
              if (/unknown|unsupported|未实现|未知/i.test(msg)) {
                for (const item of postSettingsBatch) {
                  assertUnlockNotCancelled();
                  await tauri.settingsSet(item.key, item.value);
                }
              } else {
                throw batchErr;
              }
            }
            assertUnlockNotCancelled();
            if (clearCollidingWipeVerifier) {
              wipeVerifierRawRef.current = null;
            }
          }

          const latestGate = await fetchGateStatus();

          // NEW-P0-03 & P0-08: 最后一个 await 返回后的最终门禁检查——确认既未被锁定，身份与持久代次也未变化！
          if (
            sessionEpochRef.current !== startEpoch ||
            !latestGate.exists ||
            (expectedWsEpoch && latestGate.workspaceEpoch !== expectedWsEpoch)
          ) {
            throw new Error("解锁过程中会话已被锁定或身份代次已变更，操作已中止");
          }

          // 提交 Rust/内存解锁私钥句柄与 PQ 会话并在 await 返回后再次复核会话代次
          await pgp.commitUnlockedPrivateKey(decryptedPgp);
          pgpCommitted = true;
          const committedMeta = await pqSession.commitUnlockedPqKeyring(stagedPq);
          pqCommitted = true;
          if (sessionEpochRef.current !== startEpoch) {
            pgp.lockIdentity();
            throw new UnlockCancelledError("解锁过程中会话已被锁定，操作已中止");
          }
          bundlePgpSigRef.current = sigRes;
          workspaceEpochRef.current = latestGate.workspaceEpoch;
          setGateStatus(latestGate);
          const resetProt: WipeProtectionStatus = {
            hasWipePassphrase: clearCollidingWipeVerifier ? false : !!parseWipeVerifier(freshWipeRaw),
            failedWipeLimit: activeLimit,
            failedUnlockCount: 0,
          };
          wipeProtectionRef.current = resetProt;
          setWipeProtection(resetProt);

          pqMetaRef.current = committedMeta;
          myBundleRef.current = preBundle;
          sessionPassRef.current = passphrase;
          identityRef.current = activeId;
          setIdentity(activeId);
          const writeToken = activateWriteSession();
          unlockedRef.current = true;
          setUnlocked(true);
          commitPreparedWorkspace(prep, startEpoch, writeToken);
          void syncActiveProfileMeta({
            label: activeId.name,
            fingerprintPrefix: activeId.fingerprint.slice(0, 16),
          });
          void refreshSecurityPosture();

          if (clearCollidingWipeVerifier) {
            toast("检测到历史备用抹除口令与主口令冲突，已安全清除冲突配置并正常解锁", "info");
          } else if (wipeVerifierCorrupted) {
            toast("检测到备用抹除口令验证数据损坏，已跳过该配置，请在设置中重新配置", "error");
          }
          if (!demoMode && prep.savedRelayUrl) connectRelay(prep.savedRelayUrl, prep.savedRelaySecret);
          if (!demoMode && prep.loadedEndpoints.length > 0) connectSavedRoomEndpoints(prep.loadedEndpoints);
        } catch (postErr) {
          if (sessionEpochRef.current === startEpoch) {
            endActiveWriteSession(activeWriteTokenRef.current);
            activeWriteTokenRef.current = null;
            pgp.lockIdentity();
            pqMetaRef.current = null;
            myBundleRef.current = null;
            bundlePgpSigRef.current = null;
            sessionPassRef.current = "";
            identityRef.current = null;
            setIdentity(null);
            unlockedRef.current = false;
            setUnlocked(false);
          }
          throw new Error(
            `主口令已通过，但本地密钥环或工作区加载失败（未计入输错次数）：${postErr instanceof Error ? postErr.message : String(postErr)}`,
          );
        } finally {
          if (!pgpCommitted) {
            await pgp.discardLocalPrivateKey(decryptedPgp).catch(() => {});
          }
          if (!pqCommitted && stagedPq) {
            await pqSession.discardLocalPqHandle(stagedPq).catch(() => {});
          }
          if (pendingPqRef) {
            await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
          }
        }
      });
    },
    [
      activateWriteSession,
      commitPreparedWorkspace,
      connectRelay,
      connectSavedRoomEndpoints,
      demoMode,
      ensureMyBundlePgpSig,
      executeSecureWipeAndResetInternal,
      fetchGateStatus,
      lockInternal,
      prepareUnlockedWorkspace,
      refreshMyBundle,
      toast,
      withIdentityLock,
    ],
  );

  const changePass = useCallback(
    async (oldPass: string, newPass: string) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const snapMeta = pqMetaRef.current;
        const snapWorkspaceEpoch = workspaceEpochRef.current;
        if (newPass && newPass.length < 6) {
          throw new Error("新访问口令至少需要 6 位字符");
        }
        // P0-02 & P0-03: 从数据库重新读取权威身份与备用口令验证器，串行校验杜绝竞态
        const [current, freshWipeRaw] = await Promise.all([
          tauri.identityGet(),
          tauri.settingsGet(WIPE_VERIFIER_KEY),
        ]);
        if (!current) throw new Error("身份不存在或已被清理");
        if (current.pqKeys && !snapMeta) {
          throw new Error("会话已锁定或抗量子密钥未就绪，已拒绝修改口令以防丢失身份锚");
        }
        if (newPass && freshWipeRaw && (await verifyWipePassphrase(newPass, freshWipeRaw))) {
          throw new Error("新访问口令不能与备用抹除口令相同");
        }
        // 纯局部校验旧口令与重新加密，绝不在校验中提前污染全局解锁态（P0-02）
        await pgp.verifyPassphraseLocal(current.privateKey, oldPass);
        const armored = await pgp.changePassphrase(current.privateKey, oldPass, newPass);
        const newDecrypted = await pgp.decryptPrivateKeyLocal(armored, newPass);
        let newCommitted = false;
        let pendingPqRef: string | null = null;
        try {
          let pqKeys: string | null = current.pqKeys ?? null;
          if (current.pqKeys) {
            const reprot = await pqSession.reprotectPqKeyring(current.pqKeys, oldPass, newPass);
            pqKeys = reprot.pqKeysRef;
            pendingPqRef = reprot.pqKeysRef;
          }
          const nextPrimaryVerifier = newPass ? await createPrimaryPassphraseVerifier(newPass) : "";

          // 写库前最后复查会话代次与数据库备用口令（P0-02, P0-03）
          if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
            throw new Error("会话在修改口令期间已被锁定，本次更改已安全中止");
          }
          const recheckWipe = await tauri.settingsGet(WIPE_VERIFIER_KEY);
          if (newPass && recheckWipe && (await verifyWipePassphrase(newPass, recheckWipe))) {
            throw new Error("新访问口令不能与备用口令相同");
          }
          // A12: recheckWipe 与 KDF 异步等待后、真正写库前再次复核会话锁定代次
          if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
            throw new Error("会话在修改口令期间已被锁定，本次更改已安全中止");
          }

          const updated: Identity = { ...current, privateKey: armored, hasPassphrase: !!newPass, pqKeys };
          let saved: Identity;
          let nextEpoch = snapWorkspaceEpoch;
          try {
            const guarded = await tauri.identityUpdateGuarded(updated, snapWorkspaceEpoch);
            saved = guarded.identity;
            nextEpoch = guarded.workspaceEpoch;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/unknown|unsupported|未实现|未知/i.test(msg)) {
              saved = await tauri.identitySave(updated);
            } else {
              throw err;
            }
          }

          // P0-01 & P0-03: 同步更新独立主口令校验证明（及移除口令时清空保护配置），绝不吞掉代次冲突错误
          const postEntries: Array<{ key: string; value: string }> = [
            { key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: nextPrimaryVerifier },
          ];
          if (!newPass) {
            postEntries.push(
              { key: WIPE_VERIFIER_KEY, value: "" },
              { key: FAILED_WIPE_LIMIT_KEY, value: "0" },
              { key: FAILED_UNLOCK_COUNT_KEY, value: "0" },
            );
          }
          // P0-01 & P0-02 & P0-03 & NEW5-P1-02: identityUpdateGuarded 已提交新口令后，
          // 后续任意配置持久化路径（含兼容降级路径）或最终门禁重读（fetchGateStatus）失败，
          // 一律强制锁定 Store 与 PGP 并尝试刷新门禁快照，绝不残留过时解锁态！
          let latestGate: IdentityGateStatus;
          try {
            try {
              const batch = await tauri.settingsBatchSetGuarded(postEntries, nextEpoch, false);
              nextEpoch = batch.workspaceEpoch;
            } catch (batchErr) {
              const msg = batchErr instanceof Error ? batchErr.message : String(batchErr);
              if (/unknown|unsupported|未实现|未知/i.test(msg)) {
                for (const entry of postEntries) {
                  await tauri.settingsSet(entry.key, entry.value);
                }
              } else {
                throw batchErr;
              }
            }
            // P0-02 & NEW-P0-03 & NEW5-P1-02: 写库返回后必须重读持久门禁，防跨窗口清空或本窗锁定后重新挂回旧私钥；此步失败亦必须锁定
            latestGate = await fetchGateStatus();
          } catch (postSyncErr) {
            lockInternal(false);
            const fallbackGate = await fetchGateStatus().catch(() => null);
            if (fallbackGate) {
              workspaceEpochRef.current = fallbackGate.workspaceEpoch;
              setGateStatus(fallbackGate);
            } else {
              workspaceEpochRef.current = nextEpoch || "";
              setGateStatus((prev) => ({
                exists: prev.exists,
                hasPassphrase: !!newPass,
                workspaceEpoch: nextEpoch || prev.workspaceEpoch,
              }));
            }
            throw postSyncErr;
          }
          if (!latestGate.exists) {
            lockInternal(false);
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            throw new Error("身份已在其他窗口被清理，修改口令已中止");
          }
          if (
            sessionEpochRef.current !== startEpoch ||
            !unlockedRef.current ||
            (nextEpoch && latestGate.workspaceEpoch !== nextEpoch)
          ) {
            if (sessionEpochRef.current === startEpoch && unlockedRef.current) {
              lockInternal(false);
            } else {
              pgp.lockIdentity();
            }
            workspaceEpochRef.current = latestGate.workspaceEpoch;
            setGateStatus(latestGate);
            broadcastWorkspaceEvent("identity-changed", latestGate.workspaceEpoch);
            return;
          }

          await pgp.commitUnlockedPrivateKey(newDecrypted);
          newCommitted = true;
          if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
            pgp.lockIdentity();
            return;
          }

          if (!newPass) {
            wipeVerifierRawRef.current = null;
            const next: WipeProtectionStatus = {
              hasWipePassphrase: false,
              failedWipeLimit: 0,
              failedUnlockCount: 0,
            };
            wipeProtectionRef.current = next;
            setWipeProtection(next);
          }

          workspaceEpochRef.current = latestGate.workspaceEpoch || nextEpoch;
          identityRef.current = saved;
          setIdentity(saved);
          setGateStatus(latestGate);
          if (readWatermarkPendingPersistRef.current) {
            persistReadWatermarksNow();
          }
          sessionPassRef.current = newPass;
          broadcastWorkspaceEvent("identity-changed", workspaceEpochRef.current);
          toast(newPass ? "访问口令已更新" : "已移除口令", "success");
        } finally {
          if (!newCommitted) {
            await pgp.discardLocalPrivateKey(newDecrypted).catch(() => {});
          }
          if (pendingPqRef) {
            await pqSession.discardPendingPqKey(pendingPqRef).catch(() => {});
          }
          await pgp.discardPendingPrivateKey(armored).catch(() => {});
        }
      });
    },
    [broadcastWorkspaceEvent, fetchGateStatus, lockInternal, persistReadWatermarksNow, toast, withIdentityLock],
  );

  const setWipePassphrase = useCallback(
    async (mainPassphrase: string, newWipePassphrase: string) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const [gate, current] = await Promise.all([fetchGateStatus(), tauri.identityGet()]);
        const snapWsEpoch = gate.workspaceEpoch || workspaceEpochRef.current;
        if (!current || !current.hasPassphrase) {
          throw new Error("请先设置访问口令后再配置备用抹除口令");
        }
        if (!newWipePassphrase || newWipePassphrase.length < 6) {
          throw new Error("备用抹除口令至少需要 6 位字符");
        }
        if (newWipePassphrase === mainPassphrase) {
          throw new Error("备用抹除口令不能与访问口令相同");
        }
        // 纯局部校验主口令，不污染全局状态（P0-02）
        await pgp.verifyPassphraseLocal(current.privateKey, mainPassphrase);
        // P0-03: 双向复核——确认新备用口令也不能解锁当前权威私钥
        const collidesWithCurrent = await pgp
          .verifyPassphraseLocal(current.privateKey, newWipePassphrase)
          .then(() => true)
          .catch(() => false);
        if (collidesWithCurrent) {
          throw new Error("备用抹除口令不能与当前访问口令相同");
        }
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          throw new Error("会话已锁定，操作已中止");
        }
        const verifier = await createWipeVerifier(newWipePassphrase);
        // P0-01 & P0-03: 同步补齐独立主口令校验证明，并与改密共享同一持久 workspaceEpoch 在事务中推进代次
        const primaryVerifier = mainPassphrase ? await createPrimaryPassphraseVerifier(mainPassphrase) : "";
        const batchEntries: Array<{ key: string; value: string }> = [{ key: WIPE_VERIFIER_KEY, value: verifier }];
        if (primaryVerifier) {
          batchEntries.push({ key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier });
        }
        let nextEpoch = snapWsEpoch;
        try {
          const res = await tauri.settingsBatchSetGuarded(batchEntries, snapWsEpoch, true);
          nextEpoch = res.workspaceEpoch;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/unknown|unsupported|未实现|未知/i.test(msg)) {
            for (const entry of batchEntries) {
              await tauri.settingsSet(entry.key, entry.value);
            }
          } else {
            throw err;
          }
        }
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return;
        workspaceEpochRef.current = nextEpoch;
        setGateStatus((g) => ({ ...g, workspaceEpoch: nextEpoch }));
        if (readWatermarkPendingPersistRef.current) {
          persistReadWatermarksNow();
        }
        wipeVerifierRawRef.current = verifier;
        const next = { ...wipeProtectionRef.current, hasWipePassphrase: true };
        wipeProtectionRef.current = next;
        setWipeProtection(next);
        broadcastWorkspaceEvent("identity-changed", nextEpoch);
        toast("备用抹除口令已保存", "success");
      });
    },
    [broadcastWorkspaceEvent, fetchGateStatus, persistReadWatermarksNow, toast, withIdentityLock],
  );

  const clearWipePassphrase = useCallback(
    async (mainPassphrase: string) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const [gate, current] = await Promise.all([fetchGateStatus(), tauri.identityGet()]);
        const snapWsEpoch = gate.workspaceEpoch || workspaceEpochRef.current;
        if (!current) return;
        if (current.hasPassphrase) {
          await pgp.verifyPassphraseLocal(current.privateKey, mainPassphrase);
        }
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          throw new Error("会话已锁定，操作已中止");
        }
        let nextEpoch = snapWsEpoch;
        try {
          const res = await tauri.settingsBatchSetGuarded(
            [{ key: WIPE_VERIFIER_KEY, value: "" }],
            snapWsEpoch,
            true,
          );
          nextEpoch = res.workspaceEpoch;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/unknown|unsupported|未实现|未知/i.test(msg)) {
            await tauri.settingsSet(WIPE_VERIFIER_KEY, "");
          } else {
            throw err;
          }
        }
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return;
        workspaceEpochRef.current = nextEpoch;
        setGateStatus((g) => ({ ...g, workspaceEpoch: nextEpoch }));
        if (readWatermarkPendingPersistRef.current) {
          persistReadWatermarksNow();
        }
        wipeVerifierRawRef.current = null;
        const next = { ...wipeProtectionRef.current, hasWipePassphrase: false };
        wipeProtectionRef.current = next;
        setWipeProtection(next);
        broadcastWorkspaceEvent("identity-changed", nextEpoch);
        toast("已关闭备用抹除口令", "success");
      });
    },
    [broadcastWorkspaceEvent, fetchGateStatus, persistReadWatermarksNow, toast, withIdentityLock],
  );

  const setFailedWipeLimit = useCallback(
    async (mainPassphrase: string, limit: number) => {
      return withIdentityLock(async () => {
        const startEpoch = sessionEpochRef.current;
        const [gate, current] = await Promise.all([fetchGateStatus(), tauri.identityGet()]);
        const snapWsEpoch = gate.workspaceEpoch || workspaceEpochRef.current;
        if (!current || !current.hasPassphrase) {
          throw new Error("请先设置访问口令后再开启连续输错抹除");
        }
        await pgp.verifyPassphraseLocal(current.privateKey, mainPassphrase);
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) {
          throw new Error("会话已锁定，操作已中止");
        }
        const clean = limit <= 0 ? 0 : parseFailedWipeLimit(String(limit));
        // P0-01 & P0-08 & P2-06: 阈值、输错计数与独立主口令校验证明在同一事务内带代次原子写入并推进代次
        const primaryVerifier = mainPassphrase ? await createPrimaryPassphraseVerifier(mainPassphrase) : "";
        const limitEntries: Array<{ key: string; value: string }> = [
          { key: FAILED_WIPE_LIMIT_KEY, value: String(clean) },
          { key: FAILED_UNLOCK_COUNT_KEY, value: "0" },
        ];
        if (primaryVerifier) {
          limitEntries.push({ key: PRIMARY_PASSPHRASE_VERIFIER_KEY, value: primaryVerifier });
        }
        let nextEpoch = snapWsEpoch;
        try {
          const res = await tauri.settingsBatchSetGuarded(limitEntries, snapWsEpoch, true);
          nextEpoch = res.workspaceEpoch;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/unknown|unsupported|未实现|未知/i.test(msg)) {
            for (const entry of limitEntries) {
              await tauri.settingsSet(entry.key, entry.value);
            }
          } else {
            throw err;
          }
        }
        if (sessionEpochRef.current !== startEpoch || !unlockedRef.current) return;
        workspaceEpochRef.current = nextEpoch;
        setGateStatus((g) => ({ ...g, workspaceEpoch: nextEpoch }));
        if (readWatermarkPendingPersistRef.current) {
          persistReadWatermarksNow();
        }
        const next = { ...wipeProtectionRef.current, failedWipeLimit: clean, failedUnlockCount: 0 };
        wipeProtectionRef.current = next;
        setWipeProtection(next);
        broadcastWorkspaceEvent("identity-changed", nextEpoch);
        toast(clean > 0 ? `已开启连续输错 ${clean} 次自动抹除数据` : "已关闭连续输错自动抹除", "success");
      });
    },
    [broadcastWorkspaceEvent, fetchGateStatus, persistReadWatermarksNow, toast, withIdentityLock],
  );

  const addContactByFingerprint = useCallback(
    async (fpr: string, opts?: { expectedRelayUrl?: string; expectedConnGen?: number }) => {
      const norm = normalizeFpr(fpr);
      if (!/^[0-9a-f]{40}$/.test(norm) && !/^[0-9a-f]{64}$/.test(norm)) {
        throw new Error("指纹格式应为 40 或 64 位十六进制");
      }
      const client = relayClientRef.current;
      if (relayStatus !== "online" || !client) throw new Error("请先连接服务器，才能按指纹查找联系人");
      const assertSameRelay = () => {
        if (opts?.expectedRelayUrl) {
          const cur = relayUrlRef.current ? normalizeRelayUrl(relayUrlRef.current, { allowInsecure: true }) : "";
          const exp = normalizeRelayUrl(opts.expectedRelayUrl, { allowInsecure: true });
          if (cur !== exp) throw new Error("中继连接已切换，请重新查询后再添加");
        }
        if (opts?.expectedConnGen !== undefined && relayConnGenRef.current !== opts.expectedConnGen) {
          throw new Error("中继连接已切换，请重新查询后再添加");
        }
        if (relayClientRef.current !== client) {
          throw new Error("中继连接已切换，请重新查询后再添加");
        }
      };
      assertSameRelay();
      const keyMaterial = await client.keyLookupOnce(norm);
      assertSameRelay();
      if (!keyMaterial) throw new Error("服务器上没有这个指纹的账号");
      const isBundle = keyMaterial.trim().startsWith("{");
      return addContactFromKey(keyMaterial, undefined, { expectedFpr: norm, requirePgpSig: isBundle });
    },
    [relayStatus, addContactFromKey],
  );

  const addContactFromRelayDirectory = useCallback(
    async (fpr: string, opts?: { expectedRelayUrl?: string; expectedConnGen?: number }) => {
      // 零信任添加：忽略服务端昵称，始终经 key_lookup 拉取公钥材料并在本机派生核验指纹；若含 BundleV2 则额外校验双签名与 PGP 绑定
      return addContactByFingerprint(fpr, opts);
    },
    [addContactByFingerprint],
  );

  const renameContact = useCallback(async (id: number, name: string) => {
    const startEpoch = sessionEpochRef.current;
    const wsEpoch = workspaceEpochRef.current;
    const writeToken = activeWriteTokenRef.current;
    const isCallCurrent = () =>
      sessionEpochRef.current === startEpoch &&
      activeWriteTokenRef.current === writeToken &&
      unlockedRef.current &&
      isLocalCryptoReady();
    if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
    const pre = contactsRef.current.find((x) => x.id === id) ?? (await tauri.contactsList()).find((x) => x.id === id);
    if (!pre) return;
    const norm = normalizeFpr(pre.fingerprint);
    const runUpdate = async () => {
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
      const cs = await tauri.contactsList();
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
      const target = cs.find((x) => x.id === id);
      if (!target) return;
      const targetNorm = normalizeFpr(target.fingerprint);
      const shouldCommitClock = Boolean(targetNorm && normalizeFpr(identityRef.current?.fingerprint) !== targetNorm);
      let updated: Contact;
      let updatedAt: number | null = null;
      if (shouldCommitClock) {
        const committed = await withContactClockWriteLock(async () => {
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
          const prev = contactSyncClockRef.current.get(targetNorm);
          const prevTs = prev ? Math.max(prev.lastUpdatedAt, prev.deletedAt ?? 0) : 0;
          const nextTs = nextMonotonicTimestamp(prevTs);
          const candidateClock = new Map(contactSyncClockRef.current);
          candidateClock.set(targetNorm, { lastUpdatedAt: nextTs });
          const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
            startEpoch,
            wsEpoch,
            writeToken,
          });
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
          const saved = await tauri.contactUpdate(
            { ...target, name },
            wsEpoch || undefined,
            writeToken ?? undefined,
            clockEntry,
          );
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
          setContactSyncClockMap(candidateClock);
          return { saved, nextTs };
        });
        updated = committed.saved;
        updatedAt = committed.nextTs;
      } else {
        updated = await tauri.contactUpdate({ ...target, name }, wsEpoch || undefined, writeToken ?? undefined);
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消修改联系人备注");
        contactClockVersionRef.current += 1;
      }
      contactsRef.current = contactsRef.current.map((x) => (x.id === id ? updated : x));
      setContacts(contactsRef.current);
      if (targetNorm && updated.publicKey && updatedAt !== null && deviceIdRef.current) {
        void emitSelfSyncPayload({
          v: 1,
          kind: "pigeon-sync-contact",
          originDeviceId: deviceIdRef.current,
          action: "upsert",
          fingerprint: targetNorm,
          name: updated.name,
          publicKey: updated.publicKey,
          verified: updated.verified,
          createdAt: updated.createdAt,
          updatedAt,
        });
      }
    };
    if (norm) {
      await withContactFprLock(norm, runUpdate);
    } else {
      await runUpdate();
    }
  }, [
    buildEncryptedContactClockEntry,
    emitSelfSyncPayload,
    isLocalCryptoReady,
    withContactClockWriteLock,
    withContactFprLock,
  ]);

  const setContactVerified = useCallback(async (id: number, verified: boolean) => {
    const startEpoch = sessionEpochRef.current;
    const wsEpoch = workspaceEpochRef.current;
    const writeToken = activeWriteTokenRef.current;
    const isCallCurrent = () =>
      sessionEpochRef.current === startEpoch &&
      activeWriteTokenRef.current === writeToken &&
      unlockedRef.current &&
      isLocalCryptoReady();
    if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
    const pre = contactsRef.current.find((x) => x.id === id) ?? (await tauri.contactsList()).find((x) => x.id === id);
    if (!pre) throw new Error("联系人不存在");
    const norm = normalizeFpr(pre.fingerprint);
    const runUpdate = async () => {
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
      const cs = await tauri.contactsList();
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
      const target = cs.find((x) => x.id === id);
      if (!target) throw new Error("联系人不存在");
      const targetNorm = normalizeFpr(target.fingerprint);
      const shouldCommitClock = Boolean(targetNorm && normalizeFpr(identityRef.current?.fingerprint) !== targetNorm);
      let updated: Contact;
      let updatedAt: number | null = null;
      if (shouldCommitClock) {
        const committed = await withContactClockWriteLock(async () => {
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
          const prev = contactSyncClockRef.current.get(targetNorm);
          const prevTs = prev ? Math.max(prev.lastUpdatedAt, prev.deletedAt ?? 0) : 0;
          const nextTs = nextMonotonicTimestamp(prevTs);
          const candidateClock = new Map(contactSyncClockRef.current);
          candidateClock.set(targetNorm, { lastUpdatedAt: nextTs });
          const clockEntry = await buildEncryptedContactClockEntry(candidateClock, {
            startEpoch,
            wsEpoch,
            writeToken,
          });
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
          const saved = await tauri.contactUpdate(
            { ...target, verified },
            wsEpoch || undefined,
            writeToken ?? undefined,
            clockEntry,
          );
          if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
          setContactSyncClockMap(candidateClock);
          return { saved, nextTs };
        });
        updated = committed.saved;
        updatedAt = committed.nextTs;
      } else {
        updated = await tauri.contactUpdate({ ...target, verified }, wsEpoch || undefined, writeToken ?? undefined);
        if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消更新联系人核验状态");
        contactClockVersionRef.current += 1;
      }
      contactsRef.current = contactsRef.current.map((x) => (x.id === id ? updated : x));
      setContacts(contactsRef.current);
      if (targetNorm && updated.publicKey && updatedAt !== null && deviceIdRef.current) {
        void emitSelfSyncPayload({
          v: 1,
          kind: "pigeon-sync-contact",
          originDeviceId: deviceIdRef.current,
          action: "upsert",
          fingerprint: targetNorm,
          name: updated.name,
          publicKey: updated.publicKey,
          verified: updated.verified,
          createdAt: updated.createdAt,
          updatedAt,
        });
      }
    };
    if (norm) {
      await withContactFprLock(norm, runUpdate);
    } else {
      await runUpdate();
    }
  }, [
    buildEncryptedContactClockEntry,
    emitSelfSyncPayload,
    isLocalCryptoReady,
    withContactClockWriteLock,
    withContactFprLock,
  ]);

  const deleteContact = useCallback(
    async (id: number) => {
      const startEpoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current || undefined;
      const writeToken = activeWriteTokenRef.current ?? undefined;
      const isCallCurrent = () =>
        sessionEpochRef.current === startEpoch &&
        activeWriteTokenRef.current === (writeToken ?? null) &&
        unlockedRef.current;
      if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
      const targetFpr = normalizeFpr(contactsRef.current.find((x) => x.id === id)?.fingerprint);
      let snapMsgs = [...(messagesRef.current[String(id)] ?? [])];
      let deleteTs: number | null = null;
      const performDelete = async () => {
        if (targetFpr) {
          await withContactClockWriteLock(async () => {
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
            const prev = contactSyncClockRef.current.get(targetFpr);
            const prevTs = prev ? Math.max(prev.lastUpdatedAt, prev.deletedAt ?? 0) : 0;
            const nextTs = nextMonotonicTimestamp(prevTs);
            const candidate = new Map(contactSyncClockRef.current);
            candidate.set(targetFpr, { lastUpdatedAt: nextTs, deletedAt: nextTs });
            // R5-P2-01: 先在墓碑锁外加密时钟，避免时钟加密挂起时阻塞并发到达的同步图片清单；加密完成后再基于 seqBefore 收集并原子提交墓碑
            const clockEntry = await buildEncryptedContactClockEntry(candidate, {
              startEpoch,
              wsEpoch: wsEpoch ?? "",
              writeToken: writeToken ?? null,
            });
            for (let attempt = 0; attempt < 5; attempt += 1) {
              if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
              const seqBefore = syncImgManifestSeqRef.current;
              const tombVerBefore = syncImgTombstoneVersionRef.current;
              snapMsgs = [...(messagesRef.current[String(id)] ?? [])];
              const syncImgKeys = await collectSyncImageTombstoneKeys(snapMsgs, {
                contactId: id,
                contactFpr: targetFpr,
              });
              const builtTomb =
                syncImgKeys.size > 0
                  ? await buildEncryptedSyncImgTombstonesEntry(syncImgKeys, {
                      startEpoch,
                      wsEpoch: wsEpoch ?? "",
                      writeToken: writeToken ?? null,
                    })
                  : null;
              const retryNeeded = await withSyncImgTombstoneWriteLock(async () => {
                if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
                const changed =
                  syncImgManifestSeqRef.current !== seqBefore ||
                  syncImgTombstoneVersionRef.current !== tombVerBefore;
                if (changed && attempt < 4) {
                  return true;
                }
                let finalBuiltTomb = builtTomb;
                if (changed) {
                  snapMsgs = [...(messagesRef.current[String(id)] ?? [])];
                  const latestKeys = await collectSyncImageTombstoneKeys(snapMsgs, {
                    contactId: id,
                    contactFpr: targetFpr,
                  });
                  finalBuiltTomb =
                    latestKeys.size > 0
                      ? await buildEncryptedSyncImgTombstonesEntry(latestKeys, {
                          startEpoch,
                          wsEpoch: wsEpoch ?? "",
                          writeToken: writeToken ?? null,
                        })
                      : null;
                }
                if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
                await tauri.contactDeleteGuarded(id, {
                  clockEntry,
                  tombstoneEntry: finalBuiltTomb?.entry ?? null,
                  expectedEpoch: wsEpoch,
                  expectedSessionToken: writeToken,
                });
                if (!isCallCurrent()) return false;
                setContactSyncClockMap(candidate);
                if (finalBuiltTomb) {
                  setPersistedSyncImgTombstonesMap(finalBuiltTomb.candidate);
                  for (const k of finalBuiltTomb.normalizedKeys) {
                    tombstonedStorageIdsRef.current.add(k);
                  }
                }
                contactsRef.current = contactsRef.current.filter((x) => x.id !== id);
                setContacts(contactsRef.current);
                deleteTs = nextTs;
                return false;
              });
              if (!retryNeeded) break;
            }
          });
        } else {
          for (let attempt = 0; attempt < 5; attempt += 1) {
            if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
            const seqBefore = syncImgManifestSeqRef.current;
            const tombVerBefore = syncImgTombstoneVersionRef.current;
            snapMsgs = [...(messagesRef.current[String(id)] ?? [])];
            const syncImgKeys = await collectSyncImageTombstoneKeys(snapMsgs, { contactId: id });
            const builtTomb =
              syncImgKeys.size > 0
                ? await buildEncryptedSyncImgTombstonesEntry(syncImgKeys, {
                    startEpoch,
                    wsEpoch: wsEpoch ?? "",
                    writeToken: writeToken ?? null,
                  })
                : null;
            const retryNeeded = await withSyncImgTombstoneWriteLock(async () => {
              if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
              const changed =
                syncImgManifestSeqRef.current !== seqBefore ||
                syncImgTombstoneVersionRef.current !== tombVerBefore;
              if (changed && attempt < 4) {
                return true;
              }
              let finalBuiltTomb = builtTomb;
              if (changed) {
                snapMsgs = [...(messagesRef.current[String(id)] ?? [])];
                const latestKeys = await collectSyncImageTombstoneKeys(snapMsgs, { contactId: id });
                finalBuiltTomb =
                  latestKeys.size > 0
                    ? await buildEncryptedSyncImgTombstonesEntry(latestKeys, {
                        startEpoch,
                        wsEpoch: wsEpoch ?? "",
                        writeToken: writeToken ?? null,
                      })
                    : null;
              }
              if (!isCallCurrent()) throw new Error("会话已锁定或已切换，已取消删除联系人");
              if (finalBuiltTomb) {
                await tauri.contactDeleteGuarded(id, {
                  tombstoneEntry: finalBuiltTomb.entry,
                  expectedEpoch: wsEpoch,
                  expectedSessionToken: writeToken,
                });
                if (!isCallCurrent()) return false;
                setPersistedSyncImgTombstonesMap(finalBuiltTomb.candidate);
                for (const k of finalBuiltTomb.normalizedKeys) {
                  tombstonedStorageIdsRef.current.add(k);
                }
              } else {
                await tauri.contactDelete(id, wsEpoch, writeToken);
                if (!isCallCurrent()) return false;
              }
              contactClockVersionRef.current += 1;
              contactsRef.current = contactsRef.current.filter((x) => x.id !== id);
              setContacts(contactsRef.current);
              return false;
            });
            if (!retryNeeded) break;
          }
        }
      };
      try {
        if (targetFpr) {
          await withContactFprLock(targetFpr, performDelete);
        } else {
          await performDelete();
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        toast(`删除联系人失败：${msg}`, "error");
        throw err;
      }
      if (!isCallCurrent()) return;
      contactsRef.current = contactsRef.current.filter((x) => x.id !== id);
      setContacts(contactsRef.current);
      // Round-12 Important 1: 移除会话内存消息前合并实时消息与旧快照，确保快照后并发发送且已收齐回执（追踪器已清）的附件也能进入物理清理
      const liveContactMsgs = messagesRef.current[String(id)] ?? [];
      const mergedContactMsgMap = new Map<number, Message>();
      for (const m of snapMsgs) mergedContactMsgMap.set(m.id, m);
      for (const m of liveContactMsgs) mergedContactMsgMap.set(m.id, m);
      const mergedContactMsgs = [...mergedContactMsgMap.values()];
      const { [String(id)]: _removedRef, ...restRef } = messagesRef.current;
      messagesRef.current = restRef;
      setMessages((m) => {
        const { [String(id)]: _removed, ...rest } = m;
        return rest;
      });
      pruneConversationReadWatermark(`chat:${id}`);
      setView((v) => (v && v.type === "chat" && v.contactId === id ? null : v));
      // P1-06 & P1-15 & R3-P2-01 & R5-P2-01: 联系人删除、时钟墓碑与同步图片墓碑均已同事务原子落盘，随后清理磁盘附件与传输检查点
      await cleanupAttachmentsFromMessages(mergedContactMsgs, {
        contactId: id,
        contactFpr: targetFpr,
        skipTombstonePersist: true,
      }).catch(() => {});
      // Round-11 Important 1: 异步清理返回后必须复核原会话，防止切档案后以新身份向新档案其他设备误广播旧删除事件
      if (!isCallCurrent()) return;
      if (targetFpr && deleteTs !== null && deviceIdRef.current) {
        void emitSelfSyncPayload({
          v: 1,
          kind: "pigeon-sync-contact",
          originDeviceId: deviceIdRef.current,
          action: "delete",
          fingerprint: targetFpr,
          updatedAt: deleteTs,
        });
      }
      toast("联系人已删除", "success");
    },
    [
      buildEncryptedContactClockEntry,
      buildEncryptedSyncImgTombstonesEntry,
      cleanupAttachmentsFromMessages,
      collectSyncImageTombstoneKeys,
      emitSelfSyncPayload,
      pruneConversationReadWatermark,
      setContactSyncClockMap,
      setPersistedSyncImgTombstonesMap,
      toast,
      withContactClockWriteLock,
      withContactFprLock,
      withSyncImgTombstoneWriteLock,
    ],
  );

  // ---------- Serverless 房间状态同步与消息路由（P0-2, P0-5, P1-5, P1-10, P1-17） ----------

  handleRoomStateRef.current = async (ep: RoomEndpoint, state: RoomStateEvent) => {
    const startEpoch = sessionEpochRef.current;
    const isAlive = () =>
      sessionEpochRef.current === startEpoch && Boolean(identityRef.current) && pgp.isUnlocked();
    const myFpr = normalizeFpr(identityRef.current?.fingerprint);
    if (!myFpr || !isAlive()) return;
    const latestEpPre = roomEndpointsRef.current.find((x) => x.id === ep.id);
    if (!latestEpPre) return;
    // R7-P1-01: 在任何第一阶段异步校验前快照入场时已存在的联系人指纹，防止并发删除后在第二阶段误走新增路径复活联系人
    const existedAtEntry = new Set(
      contactsRef.current.map((c) => normalizeFpr(c.fingerprint)).filter(Boolean),
    );

    // P1-17: 严格核对远端快照 mode 与本地已固定端点模式一致；若 DM 房间被篡改为 group/非法模式，立即阻断，绝不写入任何联系人！
    if (state.mode !== latestEpPre.mode) {
      toast(
        `安全警告：房间「${latestEpPre.name}」远端模式（${state.mode}）与本地绑定模式（${latestEpPre.mode}）不一致，已阻断同步！`,
        "error",
      );
      return;
    }

    // P1-17: 第一阶段纯内存校验全部成员公钥与 PQ 密钥束，不写入任何联系人数据
    interface VerifiedPeerEntry {
      fpr: string;
      keyId: string;
      name: string;
      publicKey: string;
      verifiedBundle: BundleV2 | null;
      verifiedBundleText: string | null;
    }
    const verifiedMemberFprs: string[] = [];
    const verifiedPeers: VerifiedPeerEntry[] = [];

    for (const m of state.members) {
      const claimedFpr = normalizeFpr(m.fingerprint);
      if (claimedFpr === myFpr) {
        verifiedMemberFprs.push(myFpr);
        continue;
      }

      // 1. 严格校验快照公钥（拒私钥、核对派生指纹与声明指纹一致）
      let derivedPubFpr: string;
      let peerKeyId = "";
      let peerDisplayName = "";
      try {
        const info = await pgp.inspectPublicKey(m.publicKey);
        if (!isAlive()) return;
        derivedPubFpr = normalizeFpr(info.fingerprint);
        peerKeyId = info.keyId ?? "";
        peerDisplayName = (info.name ?? "").trim();
      } catch {
        if (!isAlive()) return;
        continue; // 跳过非法公钥成员
      }
      if (derivedPubFpr !== claimedFpr) {
        toast(`安全警告：房间快照中成员 ${claimedFpr.slice(0, 8)} 的公钥与指纹不符，已忽略`, "error");
        continue;
      }

      // 2. 若携带 PQ bundle，严格验证双向 PGP↔PQ 交叉签名且绝不静默降级异常束（P0-2）
      let verifiedBundle: BundleV2 | null = null;
      let verifiedBundleText: string | null = null;
      if (m.bundle && m.bundle.trim().length > 0) {
        const inspection = inspectKeyMaterial(m.bundle);
        if (inspection.kind !== "bundle-v2") {
          toast(`安全警告：成员 ${claimedFpr.slice(0, 8)} 的抗量子密钥束异常（${inspection.kind === "invalid" ? inspection.reason : "格式不符"}），已拒绝降级`, "error");
          continue;
        }
        const check = await verifyBundleIntegrity(inspection.bundle, {
          expectedFpr: claimedFpr,
          requirePgpSig: true,
        });
        if (!isAlive()) return;
        if (!check.ok) {
          toast(`安全警告：成员 ${claimedFpr.slice(0, 8)} 的密钥束校验失败（${check.reason}），已拒绝`, "error");
          continue;
        }
        verifiedBundle = inspection.bundle;
        verifiedBundleText = m.bundle.trim();
      }

      verifiedMemberFprs.push(claimedFpr);
      verifiedPeers.push({
        fpr: claimedFpr,
        keyId: peerKeyId,
        name: peerDisplayName,
        publicKey: m.publicKey,
        verifiedBundle,
        verifiedBundleText,
      });
    }

    const latestEp = roomEndpointsRef.current.find((x) => x.id === ep.id);
    if (!latestEp) return;

    // P1-17: DM 模式下，在写库添加任何陌生联系人之前，先完成全部对端指纹与人数约束校验
    if (state.mode === "dm") {
      const uniquePeerFprs = [...new Set(verifiedPeers.map((p) => p.fpr))];
      if (uniquePeerFprs.length > 1) {
        toast("安全警告：私聊房间返回了多于一位对端成员，已阻断导入与绑定！", "error");
        return;
      }
      const peerFpr = uniquePeerFprs[0];
      if (peerFpr) {
        if (latestEp.expectedPeerFpr && normalizeFpr(latestEp.expectedPeerFpr) !== peerFpr) {
          toast("安全警告：房间对端指纹与邀请预期不一致，已阻断自动导入与绑定！", "error");
          return;
        }
        if (latestEp.contactId !== null) {
          const boundContact = contactsRef.current.find((c) => c.id === latestEp.contactId);
          if (boundContact && normalizeFpr(boundContact.fingerprint) !== peerFpr) {
            toast("安全警告：私聊房间对端指纹已改变，已拒绝中继改绑与导入！", "error");
            return;
          }
        }
      }
    }

    // 第二阶段：通过安全门禁后再落库同步联系人
    const syncedContacts = new Map<string, Contact>();
    for (const peer of verifiedPeers) {
      if (!isAlive()) return;
      const { fpr: claimedFpr, keyId: peerKeyId, name: peerName, publicKey, verifiedBundle, verifiedBundleText } = peer;
      const existingContact = contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === claimedFpr);

      if (!existingContact) {
        // R7-P1-01: 若入场时该联系人已存在而此时已消失，说明在第一阶段异步校验期间被并发删除，绝不自动复活
        if (existedAtEntry.has(claimedFpr)) {
          continue;
        }
        try {
          const material = verifiedBundleText ?? publicKey;
          const added = await addContactFromKey(material, peerName || undefined, {
            expectedFpr: claimedFpr,
            requirePgpSig: Boolean(verifiedBundleText),
            skipIfDeletedAtOrAfter: latestEp.createdAt,
          });
          if (!isAlive()) return;
          syncedContacts.set(claimedFpr, added);
        } catch {
          if (!isAlive()) return;
          /* 跳过入库失败或端点创建后已存在本地删除墓碑的成员 */
        }
      } else {
        // R6-P1-01: 房间成员公钥/占位名同步同样在指纹锁 + 时钟锁内重读最新联系人行并仅合并安全变更，绝不覆盖并发编辑的备注或核验状态
        let currentContact: Contact | null = null;
        let anchorWarningName: string | null = null;
        let pqUpgradeNoticeName: string | null = null;
        const roomWsEpoch = workspaceEpochRef.current || undefined;
        const roomWriteToken = activeWriteTokenRef.current ?? undefined;
        await withContactFprLock(claimedFpr, async () => {
          await withContactClockWriteLock(async () => {
            if (!isAlive()) return;
            const freshList = await tauri.contactsList();
            if (!isAlive()) return;
            const latest = freshList.find((x) => normalizeFpr(x.fingerprint) === claimedFpr);
            if (!latest) return;
            currentContact = latest;
            // 仅当联系人名称为系统自动生成的 KeyID / 指纹占位名时自动修复为公钥真实昵称，绝不覆盖用户自定义备注
            const curNameUpper = latest.name.trim().toUpperCase();
            const isFallbackName =
              Boolean(peerName) &&
              ((peerKeyId && curNameUpper === peerKeyId.toUpperCase()) ||
                curNameUpper === claimedFpr.slice(0, 16).toUpperCase() ||
                latest.name.trim().toLowerCase() === `联系人 ${claimedFpr.slice(0, 8)}`);
            let nextPatch: Partial<Contact> | null = null;
            if (isFallbackName && peerName !== latest.name) {
              nextPatch = { name: peerName };
            }
            if (verifiedBundle && verifiedBundleText) {
              const currentBundle = parseContactBundle(latest);
              if (currentBundle) {
                const sameAnchor = pqIdentityAnchor(currentBundle) === pqIdentityAnchor(verifiedBundle);
                const curGen = currentBundle.gen ?? 1;
                const incGen = verifiedBundle.gen ?? 1;
                const curRevs = currentBundle.revocations ?? [];
                const incRevSet = new Set((verifiedBundle.revocations ?? []).map((r) => canonicalJson(r)));
                const preservesRevs = curRevs.every((r) => incRevSet.has(canonicalJson(r)));
                if (!sameAnchor) {
                  anchorWarningName = latest.name;
                } else if (incGen >= curGen && preservesRevs && latest.publicKey !== verifiedBundleText) {
                  nextPatch = { ...(nextPatch ?? {}), publicKey: verifiedBundleText };
                }
              } else {
                // 原仅存 v1 PGP，现经 PGP 交叉签名升级为 v2 密钥束；原已核验状态重置，要求重新核验安全码 v2（P0-2）
                const wasVerified = latest.verified;
                nextPatch = { ...(nextPatch ?? {}), publicKey: verifiedBundleText, verified: false };
                if (wasVerified) {
                  pqUpgradeNoticeName = latest.name;
                }
              }
            }
            if (nextPatch) {
              if (!isAlive()) return;
              const updated = await tauri.contactUpdate(
                { ...latest, ...nextPatch },
                roomWsEpoch,
                roomWriteToken,
              );
              if (!isAlive()) return;
              contactClockVersionRef.current += 1;
              currentContact = updated;
              contactsRef.current = contactsRef.current.map((x) => (x.id === updated.id ? updated : x));
              setContacts(contactsRef.current);
            }
          });
        });
        if (!isAlive()) return;
        if (anchorWarningName) {
          toast(`安全警告：联系人「${anchorWarningName}」的长期抗量子身份锚发生变更，已拒绝自动替换，请当面重新核验`, "error");
        }
        if (pqUpgradeNoticeName) {
          toast(`联系人「${pqUpgradeNoticeName}」已启用抗量子密钥束，请重新核验安全码 v2`, "info");
        }
        if (currentContact) {
          syncedContacts.set(claimedFpr, currentContact);
        }
      }
    }

    const latestEpAfter = roomEndpointsRef.current.find((x) => x.id === ep.id);
    if (!latestEpAfter) return;
    let nextEp: RoomEndpoint = latestEpAfter;
    let epChanged = false;

    if (state.mode === "dm") {
      const peerFpr = verifiedMemberFprs.find((f) => f !== myFpr);
      if (peerFpr) {
        // P1-02: 持久化记录此联系人曾绑定独立房间私聊，解绑后仍生效
        recordRoomBoundDmFpr(peerFpr);
        const peerContact =
          syncedContacts.get(peerFpr) ??
          contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === peerFpr);
        if (peerContact) {
          if (latestEpAfter.contactId !== peerContact.id) {
            const duplicateDm = roomEndpointsRef.current.find(
              (x) => x.id !== latestEpAfter.id && x.mode === "dm" && x.contactId === peerContact.id,
            );
            nextEp = { ...latestEpAfter, contactId: peerContact.id, expectedPeerFpr: peerFpr };
            epChanged = true;
            setView((v) =>
              v?.type === "room" && v.endpointId === latestEpAfter.id
                ? { type: "chat", contactId: peerContact.id, endpointId: latestEpAfter.id }
                : v,
            );
            toast(
              duplicateDm
                ? `「${peerContact.name}」已加入新私聊房间，可在聊天顶栏切换多条线路`
                : `「${peerContact.name}」已加入私聊房间，端到端加密通道已就绪`,
              "success",
            );
          }
        }
      } else if (latestEpAfter.contactId !== null) {
        // P1-5: DM 对端离开房间 → 解除在线绑定并恢复等待态提示
        nextEp = { ...latestEpAfter, contactId: null };
        epChanged = true;
        toast(`私聊房间「${latestEpAfter.name}」的对端已离开，通道已恢复等待状态`, "info");
      }
    } else {
      let groupId = latestEpAfter.groupId ?? stableGroupIdForRoomUrl(latestEpAfter.url);
      if (!latestEpAfter.groupId) {
        const colliding = roomEndpointsRef.current.find(
          (e) => e.id !== latestEpAfter.id && e.mode === "group" && e.groupId === groupId && e.url !== latestEpAfter.url,
        );
        if (colliding) {
          groupId = `${groupId}_${toHex(nobleSha256(new TextEncoder().encode(`case:${latestEpAfter.url}`))).slice(0, 8)}`;
        }
      }
      const existingGroup = groupsRef.current.find((g) => g.id === groupId);
      const groupName = latestEpAfter.name || state.roomName || "加密群聊";
      const prevSet = new Set((existingGroup?.members ?? []).map((f) => normalizeFpr(f)));
      const newlyAdded = existingGroup
        ? verifiedMemberFprs.filter((f) => f !== myFpr && !prevSet.has(f))
        : [];

      const membersChanged =
        !existingGroup ||
        existingGroup.name !== groupName ||
        existingGroup.members.length !== verifiedMemberFprs.length ||
        existingGroup.members.some((f, i) => normalizeFpr(f) !== verifiedMemberFprs[i]);
      if (membersChanged) {
        if (!isAlive()) return;
        const saved = await tauri.groupUpsert({
          id: groupId,
          name: groupName,
          creator: existingGroup?.creator ?? myFpr,
          members: verifiedMemberFprs,
          createdAt: existingGroup?.createdAt ?? latestEpAfter.createdAt,
        });
        if (!isAlive()) return;
        groupsRef.current = [...groupsRef.current.filter((x) => x.id !== saved.id), saved];
        setGroups(groupsRef.current);
        if (!existingGroup) {
          setMessages((m) => ({ ...m, [groupId]: m[groupId] ?? [] }));
        } else if (newlyAdded.length > 0) {
          toast(`群聊「${groupName}」新增 ${newlyAdded.length} 位成员，请在群详情核验指纹`, "info");
        }
      }
      if (latestEpAfter.groupId !== groupId) {
        nextEp = { ...latestEpAfter, groupId };
        epChanged = true;
      }
      recordRoomBoundGroupId(groupId);
    }

    if (!nextEp.wasApproved && state.members.some((m) => normalizeFpr(m.fingerprint) === myFpr)) {
      nextEp = { ...nextEp, wasApproved: true };
      epChanged = true;
    }

    if (epChanged) {
      if (!isAlive()) return;
      const guard: SessionWriteGuard = { startEpoch, writeToken: activeWriteTokenRef.current };
      const expectedRev = latestEpAfter.revision ?? 0;
      const expectedUrl = latestEpAfter.url;
      const patch = nextEp;
      const committedRes = await commitEndpointTransition({
        guard,
        endpointId: latestEpAfter.id,
        expected: { url: expectedUrl, revision: expectedRev },
        buildNext: (cur) => ({
          ...cur,
          ...(patch.contactId !== undefined ? { contactId: patch.contactId } : {}),
          ...(patch.expectedPeerFpr !== undefined ? { expectedPeerFpr: patch.expectedPeerFpr } : {}),
          ...(patch.groupId !== undefined ? { groupId: patch.groupId } : {}),
          ...(patch.wasApproved !== undefined ? { wasApproved: patch.wasApproved } : {}),
        }),
      });
      if (
        !committedRes.committed ||
        !isAlive() ||
        roomEndpointsRef.current.find((x) => x.id === committedRes.endpoint.id)?.revision !== committedRes.endpoint.revision
      ) {
        return;
      }
      endpointManagerRef.current?.updateEndpointMeta(committedRes.endpoint);
      if (state.mode === "group" && committedRes.endpoint.groupId) {
        setView((v) =>
          v?.type === "room" && v.endpointId === committedRes.endpoint.id
            ? { type: "group", groupId: committedRes.endpoint.groupId! }
            : v,
        );
      }
    }
  };

  handleRoomMessageRef.current = async (
    ep: RoomEndpoint,
    from: string,
    outerMsgId: string,
    blocks: string[],
    createdAt: number,
    queueId?: string,
  ) => {
    const startEpoch = sessionEpochRef.current;
    const writeToken = activeWriteTokenRef.current;
    const boundMgr = endpointManagerRef.current;
    const isSameRoomSession = () =>
      sessionEpochRef.current === startEpoch &&
      activeWriteTokenRef.current === writeToken &&
      unlockedRef.current &&
      isLocalCryptoReady() &&
      endpointManagerRef.current === boundMgr;
    if (!isSameRoomSession()) return;

    const text = blocks.join("\n\n");
    const latestEp = roomEndpointsRef.current.find((x) => x.id === ep.id) ?? ep;
    const normFrom = normalizeFpr(from);
    const roomId = roomContextId(latestEp);
    const serverQueuedAt = normalizeServerTimestampMs(createdAt) ?? null;

    let report: ReceiveReport;
    if (latestEp.mode === "group" && latestEp.groupId) {
      recordRoomBoundGroupId(latestEp.groupId);
      report = await receivePasteInternal(text, null, {
        senderFpr: normFrom,
        groupId: latestEp.groupId,
        roomId,
        expectedOuterMsgId: outerMsgId || null,
        requireContext: true,
        expectedSessionEpoch: startEpoch,
        expectedWriteToken: writeToken,
        channel: "room",
        serverQueuedAt,
      });
    } else {
      recordRoomBoundDmFpr(normFrom);
      const contact =
        (latestEp.contactId !== null
          ? contactsRef.current.find((c) => c.id === latestEp.contactId)
          : undefined) ?? contactsRef.current.find((c) => normalizeFpr(c.fingerprint) === normFrom);
      report = await receivePasteInternal(text, contact?.id ?? null, {
        senderFpr: normFrom,
        groupId: null,
        roomId,
        expectedOuterMsgId: outerMsgId || null,
        requireContext: true,
        expectedSessionEpoch: startEpoch,
        expectedWriteToken: writeToken,
        channel: "room",
        serverQueuedAt,
      });
    }

    if (!isSameRoomSession()) return;
    // P0-5: 仅在本地可靠落库、确认已去重或可靠消费端到端控制帧（如已读回执）后才显式 ACK 删除服务端队列项；缺钥/失败绝不 ACK
    if (
      queueId &&
      report.errors.length === 0 &&
      (report.addedCount > 0 || report.duplicates > 0 || (report.controlConsumed ?? 0) > 0)
    ) {
      await boundMgr?.ack(latestEp.id, [queueId]).catch(() => {});
    } else if (report.errors.length > 0) {
      toast(report.errors[0], "error");
    }
  };

  // ---------- 发送（P1-5 诚实状态 + P1-6 网络自动分块 + P0-3 上下文签名 + P1-16/18） ----------

  const persistOutgoing = useCallback(
    async (params: {
      contactId: number | null;
      groupId: string | null;
      text: string;
      msgId: string;
      binary: Uint8Array;
      viaRelay: boolean;
      relayTarget: string | null;
      roomEndpointId?: string | null;
      boundEndpointVersion?: string | null;
      createdAt?: number;
      startEpoch?: number;
      wsEpoch?: string;
      writeToken?: number | null;
      boundRelayClient?: RelayClient | null;
      boundRelayConnGen?: number;
      boundRelaySessionGen?: number;
      boundRelayUrl?: string | null;
      recipientBundleGens?: Record<string, number>;
      groupMembersKey?: string;
    }) => {
      const startEpoch = params.startEpoch ?? sessionEpochRef.current;
      const writeToken = params.writeToken !== undefined ? params.writeToken : activeWriteTokenRef.current;
      const wsEpoch = params.wsEpoch ?? workspaceEpochRef.current;
      const assertSessionAndRelayCurrent = () => {
        if (
          sessionEpochRef.current !== startEpoch ||
          activeWriteTokenRef.current !== writeToken ||
          !unlockedRef.current ||
          !identityRef.current
        ) {
          throw new Error("会话已锁定或已切换，发送已中止");
        }
        if (params.roomEndpointId && params.boundEndpointVersion !== undefined) {
          const liveEp = roomEndpointsRef.current.find((e) => e.id === params.roomEndpointId);
          if (
            !liveEp ||
            roomEndpointVersionKey(liveEp) !== params.boundEndpointVersion ||
            roomRuntimesRef.current[params.roomEndpointId]?.status !== "online"
          ) {
            throw new Error("房间节点配置已变更或已断开，发送已中止，请重试");
          }
        }
        if (params.viaRelay && params.boundRelayClient) {
          if (
            relayClientRef.current !== params.boundRelayClient ||
            (params.boundRelaySessionGen !== undefined && relayConnGenRef.current !== params.boundRelaySessionGen) ||
            (params.boundRelayConnGen !== undefined && params.boundRelayClient.getConnectionGen() !== params.boundRelayConnGen) ||
            params.boundRelayClient.status !== "online"
          ) {
            throw new Error("中继连接已切换或断开，发送已中止，请重试");
          }
        }
      };
      assertSessionAndRelayCurrent();

      const viaNetwork = params.viaRelay || !!params.roomEndpointId;
      const channel: MessageChannel = params.roomEndpointId ? "room" : params.viaRelay ? "relay" : "offline";
      let drafts;
      if (params.roomEndpointId) {
        const ep = roomEndpointsRef.current.find((e) => e.id === params.roomEndpointId);
        const rt = roomRuntimesRef.current[params.roomEndpointId];
        const limits = rt?.limits ?? ep?.limits ?? DEFAULT_NET_LIMITS;
        drafts = splitMessageForNetwork(params.binary, limits, {
          preferredChunkSize: settings.blockSize,
          msgId: params.msgId,
        });
      } else if (params.viaRelay) {
        // P1-01: 私人中继发送同样遵循默认 Rust 中继 8192 B / 128 块上限
        drafts = splitMessageForNetwork(params.binary, DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: settings.blockSize,
          msgId: params.msgId,
        });
      } else {
        drafts = splitMessage(params.binary, { chunkSize: settings.blockSize, msgId: params.msgId });
      }
      const blockTexts = drafts.map((b) => b.text);
      // P1-05: 落盘消息正文使用本机数据密钥加密，内存中展示明文
      const encOutBody = await encryptMessageBody(params.text);
      assertSessionAndRelayCurrent();
      const effectiveCreatedAt =
        typeof params.createdAt === "number" && Number.isSafeInteger(params.createdAt) && params.createdAt > 0
          ? params.createdAt
          : Date.now();
      const savedMsg = await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
        tauri.messageAdd(
          {
            contactId: params.contactId,
            groupId: params.groupId,
            direction: "out",
            body: encOutBody,
            msgId: params.msgId,
            blocks: blockTexts,
            signatureOk: true,
            // P1-5: 网络发出前先记 "sending"，仅收到服务端 ACK 后才升为 "sent"/"queued"
            status: viaNetwork ? "sending" : "local",
            senderFpr: normalizeFpr(identityRef.current?.fingerprint) || null,
            channel,
            createdAt: effectiveCreatedAt,
          },
          ep,
          writeToken ?? undefined,
        ),
      );
      // I-2: messageAdd 返回后立即重新核验原会话与写令牌，防止锁屏或切换身份后旧异步回调污染新会话内存或误发包
      if (
        sessionEpochRef.current !== startEpoch ||
        activeWriteTokenRef.current !== writeToken ||
        !unlockedRef.current ||
        !identityRef.current
      ) {
        throw new Error("会话已锁定或已切换，发送已中止");
      }
      const msg: Message = { ...savedMsg, body: params.text };
      const boundEndpointVersion =
        params.boundEndpointVersion !== undefined
          ? params.boundEndpointVersion
          : params.roomEndpointId
            ? roomEndpointVersionKey(roomEndpointsRef.current.find((e) => e.id === params.roomEndpointId))
            : null;
      // P1-18 & I-5: 仅记录封包前固定的端点版本（绝不以写库后变更的新端点版本覆盖旧密文上下文），防跨线路/改址/跨 WFS 轮换重放旧密文
      outgoingTargetMapRef.current.set(params.msgId, {
        endpointId: params.roomEndpointId ?? null,
        endpointVersion: boundEndpointVersion,
        viaRelay: params.viaRelay,
        relayUrl: params.boundRelayUrl ?? null,
        createdAt: Date.now(),
        recipientBundleGens: params.recipientBundleGens ?? {},
        ...(params.groupMembersKey !== undefined ? { groupMembersKey: params.groupMembersKey } : {}),
      });
      const key = params.groupId ?? String(params.contactId);
      upsertMessageInState(key, msg);

      if (params.roomEndpointId) {
        const liveEpNow = roomEndpointsRef.current.find((e) => e.id === params.roomEndpointId);
        const stillSameRoomEp =
          params.boundEndpointVersion === undefined ||
          (Boolean(liveEpNow) &&
            roomEndpointVersionKey(liveEpNow) === params.boundEndpointVersion &&
            roomRuntimesRef.current[params.roomEndpointId]?.status === "online");
        registerPendingAck(params.msgId, key, msg.id);
        const ok = stillSameRoomEp
          ? (endpointManagerRef.current?.send(params.roomEndpointId, params.msgId, blockTexts) ?? false)
          : false;
        if (!ok) {
          pendingSyncOutMirrorsRef.current.delete(params.msgId);
          settlePendingAck(params.msgId, "failed");
          toast(
            stillSameRoomEp
              ? "房间连接不可用，消息发送失败，可点击重试或复制密文块"
              : "房间节点配置已变更，消息发送已中止，请重试",
            "error",
          );
        }
      } else if (params.viaRelay && params.relayTarget) {
        // I-2: 始终通过启动时绑定的同一 RelayClient 发送，绝不将旧任务误投给已切换的新中继连接
        const relayClientToUse = params.boundRelayClient ?? relayClientRef.current;
        const stillSameRelay =
          Boolean(relayClientToUse) &&
          relayClientRef.current === relayClientToUse &&
          (params.boundRelaySessionGen === undefined || relayConnGenRef.current === params.boundRelaySessionGen) &&
          (params.boundRelayConnGen === undefined || relayClientToUse!.getConnectionGen() === params.boundRelayConnGen) &&
          relayClientToUse!.status === "online";
        registerPendingAck(params.msgId, key, msg.id);
        const ok = stillSameRelay ? relayClientToUse!.send(params.relayTarget, params.msgId, blockTexts) : false;
        if (!ok) {
          pendingSyncOutMirrorsRef.current.delete(params.msgId);
          settlePendingAck(params.msgId, "failed");
          toast(stillSameRelay ? "中继连接不可用，消息发送失败" : "中继连接已切换或断开，消息发送失败，请重试", "error");
        }
      }
      return { viaRelay: viaNetwork, msg };
    },
    [encryptMessageBody, registerPendingAck, settlePendingAck, settings.blockSize, toast, upsertMessageInState, withSameSessionEpochRetry],
  );

  const sendMessageInternal = useCallback(
    async (
      contact: Contact,
      text: string,
      preferredEndpointId?: string,
      opts?: { createdAt?: number },
    ) => {
      if (!contact.publicKey) throw new Error("该联系人还没有公钥，无法加密");
      if (!unlocked || !identityRef.current) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送消息");

      const sec = contactSecurity(contact.id);
      if (sec.revoked) {
        throw new Error(`该联系人身份已被吊销（${sec.revoked.reason || "安全吊销"}），禁止发送消息`);
      }

      const boundEp = endpointForContact(contact.id, preferredEndpointId);
      const boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
      const sendRoomEpVersion = boundOnline && boundEp ? roomEndpointVersionKey(boundEp) : null;
      const legacyOnline = !boundOnline && relayStatus === "online" && !!contact.fingerprint;
      const sendStartEpoch = sessionEpochRef.current;
      const sendWsEpoch = workspaceEpochRef.current;
      const sendWriteToken = activeWriteTokenRef.current;
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const peerFpr = normalizeFpr(contact.fingerprint);
      const sendRelayClient = legacyOnline ? relayClientRef.current : null;
      const sendRelayConnGen = sendRelayClient?.getConnectionGen() ?? -1;
      const sendRelaySessionGen = legacyOnline ? relayConnGenRef.current : -1;
      const sendRelayUrl =
        sendRelayClient?.url ? normalizeRelayUrl(sendRelayClient.url, { allowInsecure: true }) : null;
      const assertDmSendStillBound = () => {
        if (
          sessionEpochRef.current !== sendStartEpoch ||
          activeWriteTokenRef.current !== sendWriteToken ||
          !unlockedRef.current ||
          !identityRef.current
        ) {
          throw new Error("会话已锁定或已切换，发送已中止");
        }
        if (boundOnline && boundEp) {
          const liveEp = roomEndpointsRef.current.find((e) => e.id === boundEp.id);
          if (
            !liveEp ||
            roomEndpointVersionKey(liveEp) !== sendRoomEpVersion ||
            roomRuntimesRef.current[boundEp.id]?.status !== "online"
          ) {
            throw new Error("房间节点配置已变更或已断开，请重试发送");
          }
        }
        if (legacyOnline) {
          if (
            !sendRelayClient ||
            relayClientRef.current !== sendRelayClient ||
            relayConnGenRef.current !== sendRelaySessionGen ||
            sendRelayClient.getConnectionGen() !== sendRelayConnGen ||
            sendRelayClient.status !== "online"
          ) {
            throw new Error("中继连接已切换或断开，请重试发送");
          }
        }
      };
      // I-1 / I-1a: 经私人中继发私聊前核验并合并联系人更高代次密钥束，并在 await 后严格核对同一 client/connGen
      if (legacyOnline && peerFpr) {
        if (!sendRelayClient || sendRelayClient.status !== "online") {
          throw new Error("中继连接已断开，请先重连后再发送");
        }
        await ensureFreshContactBundlesForRelaySend([peerFpr], sendRelayClient);
        assertDmSendStillBound();
        if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送消息");
      }
      const liveContact =
        contactsRef.current.find((c) => c.id === contact.id && (!peerFpr || normalizeFpr(c.fingerprint) === peerFpr)) ??
        contactsRef.current.find((c) => peerFpr && normalizeFpr(c.fingerprint) === peerFpr) ??
        contact;
      if (!liveContact.publicKey) throw new Error("该联系人还没有公钥，无法加密");
      const liveSec = contactSecurity(liveContact.id);
      if (liveSec.revoked) {
        throw new Error(`该联系人身份已被吊销（${liveSec.revoked.reason || "安全吊销"}），禁止发送消息`);
      }
      const effectiveLegacyOnline = legacyOnline && !!liveContact.fingerprint;
      const msgId = randomMsgId();
      const sentAt =
        typeof opts?.createdAt === "number" && Number.isSafeInteger(opts.createdAt) && opts.createdAt > 0
          ? opts.createdAt
          : Date.now();
      // P1-16: 经典中继私聊也绑定稳定的 relay-dm 上下文，防止跨通道重放
      const roomId = boundOnline && boundEp ? roomContextId(boundEp) : effectiveLegacyOnline ? relayDmContextId(myFpr, peerFpr) : undefined;

      const inspection = inspectKeyMaterial(liveContact.publicKey);
      if (inspection.kind === "invalid" || inspection.kind === "empty") {
        throw new Error("该联系人的公钥数据无效，无法加密");
      }
      const peerBundleGen = inspection.kind === "bundle-v2" ? (inspection.bundle.gen ?? 1) : 0;

      let binary: Uint8Array;
      let sealV2Used = false;
      if (pqMetaRef.current && pqSession.isPqUnlocked() && inspection.kind === "bundle-v2") {
        const myBundle = myBundleRef.current ?? (await refreshMyBundle());
        assertDmSendStillBound();
        const seal = await pqSession.sealV2WithActive(
          text,
          myFpr,
          [{ fpr: peerFpr, bundle: inspection.bundle }],
          {
            bundle: myBundle,
            ctx: { roomId, msgId, recipients: [peerFpr] },
            nowMs: sentAt,
            padBucket: settingsRef.current.padSealedMessages !== false,
          },
        );
        assertDmSendStillBound();
        binary = sealToBytes(seal);
        sealV2Used = true;
      } else {
        const pgpArmor = extractPgpPublicKey(liveContact.publicKey);
        if (!pgpArmor) throw new Error("无法提取有效的 PGP 公钥");
        const encoded = pgp.encodePgpContext({ text, from: myFpr, roomId, msgId, recipients: [peerFpr], ts: sentAt });
        binary = await pgp.encryptFor(encoded, pgpArmor);
        assertDmSendStillBound();
      }

      if (effectiveLegacyOnline && peerFpr) {
        if (pendingSyncOutMirrorsRef.current.size >= 500) {
          const oldestKey = pendingSyncOutMirrorsRef.current.keys().next().value;
          if (oldestKey) pendingSyncOutMirrorsRef.current.delete(oldestKey);
        }
        pendingSyncOutMirrorsRef.current.set(msgId, {
          targetType: "dm",
          peerFpr,
          msgId,
          text,
          createdAt: sentAt,
        });
      }

      let persistRes: Awaited<ReturnType<typeof persistOutgoing>>;
      try {
        persistRes = await persistOutgoing({
          contactId: liveContact.id,
          groupId: null,
          text,
          msgId,
          binary,
          viaRelay: effectiveLegacyOnline,
          relayTarget: effectiveLegacyOnline ? peerFpr : null,
          roomEndpointId: boundOnline && boundEp ? boundEp.id : null,
          boundEndpointVersion: boundOnline && boundEp ? sendRoomEpVersion : null,
          createdAt: sentAt,
          startEpoch: sendStartEpoch,
          wsEpoch: sendWsEpoch,
          writeToken: sendWriteToken,
          boundRelayClient: effectiveLegacyOnline ? sendRelayClient : null,
          boundRelayConnGen: effectiveLegacyOnline ? sendRelayConnGen : undefined,
          boundRelaySessionGen: effectiveLegacyOnline ? sendRelaySessionGen : undefined,
          boundRelayUrl: effectiveLegacyOnline ? sendRelayUrl : null,
          recipientBundleGens: peerFpr ? { [peerFpr]: peerBundleGen } : {},
        });
      } catch (err) {
        pendingSyncOutMirrorsRef.current.delete(msgId);
        throw err;
      }
      const { viaRelay, msg: savedOutMsg } = persistRes;
      if (!viaRelay) {
        pendingSyncOutMirrorsRef.current.delete(msgId);
      } else if (effectiveLegacyOnline && peerFpr && pendingSyncOutMirrorsRef.current.has(msgId)) {
        pendingSyncOutMirrorsRef.current.set(msgId, {
          targetType: "dm",
          peerFpr,
          msgId,
          text,
          createdAt: savedOutMsg.createdAt,
        });
      }

      if (viaRelay) {
        const peerOnline =
          (peerFpr && onlineFprs.includes(peerFpr)) ||
          (boundEp &&
            peerFpr &&
            (roomRuntimesRef.current[boundEp.id]?.onlineFprs.some((f) => normalizeFpr(f) === peerFpr) ?? false));
        if (peerFpr && !peerOnline) {
          toast("对方当前离线，消息将由房间节点保管，上线即送达", "info");
        }
      } else if (!sealV2Used) {
        toast("未连接服务器：已生成密文块，请复制发送给对方", "info");
      }
    },
    [contactSecurity, endpointForContact, ensureFreshContactBundlesForRelaySend, onlineFprs, persistOutgoing, refreshMyBundle, relayStatus, toast, unlocked],
  );

  const sendMessage = useCallback(
    (contact: Contact, text: string, preferredEndpointId?: string) =>
      sendMessageInternal(contact, text, preferredEndpointId),
    [sendMessageInternal],
  );

  const sendGroupMessage = useCallback(
    async (group: Group, text: string, opts?: { createdAt?: number }) => {
      if (!unlocked || !identityRef.current) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送消息");

      // P1-03: 始终按 group.id 从最新权威 groupsRef.current 解析群记录与成员列表，绝不采信调用方可能过期的 group 参数对象
      const liveGroup = groupsRef.current.find((g) => g.id === group.id);
      if (!liveGroup) {
        throw new Error("该群组已不存在或已退出，无法发送消息");
      }

      const boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === liveGroup.id);
      const boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
      const groupRoomEpVersion = boundEp ? roomEndpointVersionKey(boundEp) : null;

      if (boundEp) {
        if (!boundOnline) throw new Error("该群聊房间未连接，请先重连房间节点");
      } else if (relayStatus !== "online") {
        throw new Error("群聊需要连接服务器，请先在设置中连接中继");
      } else if (
        liveGroup.membershipUnverified ||
        unverifiedImportedGroupIdsRef.current.has(liveGroup.id.toLowerCase())
      ) {
        // P1-03: 仅来自历史导入的群组在收到中继实时 group_state 核验当前成员名单前禁止加密群发
        throw new Error("该群组来自历史导入，尚未收到私人中继的最新成员状态，暂禁止发送；请等待重连同步最新群成员后再试");
      }

      const groupSendEpoch = sessionEpochRef.current;
      const groupWsEpoch = workspaceEpochRef.current;
      const groupWriteToken = activeWriteTokenRef.current;
      const groupRelayClient = !boundEp ? relayClientRef.current : null;
      const groupRelayConnGen = groupRelayClient?.getConnectionGen() ?? -1;
      const groupRelaySessionGen = !boundEp ? relayConnGenRef.current : -1;
      const groupRelayUrl =
        groupRelayClient?.url ? normalizeRelayUrl(groupRelayClient.url, { allowInsecure: true }) : null;

      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const memberSetKey = (members: string[]) =>
        [...new Set(members.map((f) => normalizeFpr(f)).filter(Boolean))].sort().join(",");
      const expectedMembersKey = memberSetKey(liveGroup.members);
      const assertGroupMembershipStillCurrent = () => {
        if (
          sessionEpochRef.current !== groupSendEpoch ||
          activeWriteTokenRef.current !== groupWriteToken ||
          !unlockedRef.current ||
          !identityRef.current
        ) {
          throw new Error("会话已锁定或已切换，群消息发送已中止");
        }
        if (boundEp) {
          const liveEp = roomEndpointsRef.current.find((e) => e.id === boundEp.id);
          if (
            !liveEp ||
            roomEndpointVersionKey(liveEp) !== groupRoomEpVersion ||
            roomRuntimesRef.current[boundEp.id]?.status !== "online"
          ) {
            throw new Error("群聊房间节点配置已变更或已断开，群消息发送已中止，请重试");
          }
        }
        if (!boundEp) {
          if (
            !groupRelayClient ||
            relayClientRef.current !== groupRelayClient ||
            relayConnGenRef.current !== groupRelaySessionGen ||
            groupRelayClient.getConnectionGen() !== groupRelayConnGen ||
            groupRelayClient.status !== "online"
          ) {
            throw new Error("中继连接已切换或断开，群消息发送已中止，请重试");
          }
        }
        const cur = groupsRef.current.find((g) => g.id === liveGroup.id);
        if (!cur) throw new Error("群组在发送期间已退出或被删除，已中止发送");
        if (!boundEp && (cur.membershipUnverified || unverifiedImportedGroupIdsRef.current.has(cur.id.toLowerCase()))) {
          throw new Error("群组成员状态尚未核验，已中止发送");
        }
        if (memberSetKey(cur.members) !== expectedMembersKey) {
          throw new Error("群成员列表在加密期间已变更，已取消本次发送，请重试");
        }
      };

      const otherFprs = [...new Set(liveGroup.members.map((f) => normalizeFpr(f)).filter((fpr) => fpr && fpr !== myFpr))];
      if (otherFprs.length === 0) {
        throw new Error("群房间里目前只有你，先复制邀请链接邀请成员加入");
      }

      // I-1 / I-1a / I-2: 经私人中继群发前核验并合并久未通信成员的更高代次密钥束，全程绑定初始会话与同一 client/connGen
      if (!boundEp) {
        if (!groupRelayClient || groupRelayClient.status !== "online") {
          throw new Error("中继连接已断开，请先重连后再发送群消息");
        }
        await ensureFreshContactBundlesForRelaySend(otherFprs, groupRelayClient);
        assertGroupMembershipStillCurrent();
      }

      const pqRecipients: Array<{ fpr: string; bundle: BundleV2 }> = [];
      const pgpArmors: string[] = [];
      const activeRecipientFprs: string[] = [];
      const recipientBundleGens: Record<string, number> = {};
      let skippedRevoked = 0;

      for (const fpr of otherFprs) {
        const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === fpr);
        if (!c || !c.publicKey) {
          throw new Error(`成员 ${fpr.slice(0, 8)} 尚无公钥，等待其同步后重试`);
        }
        // P0-4: 群发严格剔除已被吊销的成员
        const sec = contactSecurity(c.id);
        if (sec.revoked) {
          skippedRevoked += 1;
          continue;
        }
        const inspection = inspectKeyMaterial(c.publicKey);
        if (inspection.kind === "invalid" || inspection.kind === "empty") {
          throw new Error(`成员「${c.name}」的密钥束异常，已拒绝群发`);
        }
        activeRecipientFprs.push(fpr);
        if (inspection.kind === "bundle-v2") {
          pqRecipients.push({ fpr, bundle: inspection.bundle });
          pgpArmors.push(inspection.bundle.pgp);
          recipientBundleGens[fpr] = inspection.bundle.gen ?? 1;
        } else {
          pgpArmors.push(inspection.pgpArmor);
          recipientBundleGens[fpr] = 0;
        }
      }

      if (activeRecipientFprs.length === 0) {
        throw new Error("群内所有其他成员均已被吊销，无法发送消息");
      }
      if (skippedRevoked > 0) {
        toast(`已自动剔除 ${skippedRevoked} 位被吊销成员，不会向其加密内容密钥`, "info");
      }

      const msgId = randomMsgId();
      const sentAt =
        typeof opts?.createdAt === "number" && Number.isSafeInteger(opts.createdAt) && opts.createdAt > 0
          ? opts.createdAt
          : Date.now();
      const roomId = boundEp ? roomContextId(boundEp) : `relay-group:${liveGroup.id}`;

      assertGroupMembershipStillCurrent();
      let binary: Uint8Array;
      if (pqMetaRef.current && pqSession.isPqUnlocked() && pqRecipients.length === activeRecipientFprs.length) {
        const myBundle = myBundleRef.current ?? (await refreshMyBundle());
        assertGroupMembershipStillCurrent();
        const seal = await pqSession.sealV2WithActive(text, myFpr, pqRecipients, {
          bundle: myBundle,
          ctx: { roomId, msgId, recipients: activeRecipientFprs },
          nowMs: sentAt,
          padBucket: settingsRef.current.padSealedMessages !== false,
        });
        binary = sealToBytes(seal);
      } else if (boundEp) {
        const encoded = pgp.encodePgpContext({
          text,
          from: myFpr,
          roomId,
          msgId,
          recipients: activeRecipientFprs,
          ts: sentAt,
        });
        binary = await pgp.encryptForMany(encoded, pgpArmors);
      } else {
        throw new Error("存在成员尚无抗量子密钥束，无法群发");
      }
      assertGroupMembershipStillCurrent();

      const relayGroupOnline = !boundEp && Boolean(groupRelayClient && groupRelayClient.status === "online");
      if (relayGroupOnline) {
        if (pendingSyncOutMirrorsRef.current.size >= 500) {
          const oldestKey = pendingSyncOutMirrorsRef.current.keys().next().value;
          if (oldestKey) pendingSyncOutMirrorsRef.current.delete(oldestKey);
        }
        pendingSyncOutMirrorsRef.current.set(msgId, {
          targetType: "group",
          groupId: group.id,
          msgId,
          text,
          createdAt: sentAt,
        });
      }

      let persistRes: Awaited<ReturnType<typeof persistOutgoing>>;
      try {
        persistRes = await persistOutgoing({
          contactId: null,
          groupId: group.id,
          text,
          msgId,
          binary,
          viaRelay: !boundEp,
          relayTarget: !boundEp ? group.id : null,
          roomEndpointId: boundEp ? boundEp.id : null,
          boundEndpointVersion: boundEp ? groupRoomEpVersion : null,
          createdAt: sentAt,
          startEpoch: groupSendEpoch,
          wsEpoch: groupWsEpoch,
          writeToken: groupWriteToken,
          boundRelayClient: !boundEp ? groupRelayClient : null,
          boundRelayConnGen: !boundEp ? groupRelayConnGen : undefined,
          boundRelaySessionGen: !boundEp ? groupRelaySessionGen : undefined,
          boundRelayUrl: !boundEp ? groupRelayUrl : null,
          recipientBundleGens,
          groupMembersKey: expectedMembersKey,
        });
      } catch (err) {
        pendingSyncOutMirrorsRef.current.delete(msgId);
        throw err;
      }
      if (!persistRes.viaRelay) {
        pendingSyncOutMirrorsRef.current.delete(msgId);
      } else if (relayGroupOnline && pendingSyncOutMirrorsRef.current.has(msgId)) {
        pendingSyncOutMirrorsRef.current.set(msgId, {
          targetType: "group",
          groupId: group.id,
          msgId,
          text,
          createdAt: persistRes.msg.createdAt,
        });
      }
    },
    [buildMyBundle, contactSecurity, ensureFreshContactBundlesForRelaySend, persistOutgoing, relayStatus, toast, unlocked],
  );

  const retryMessage = useCallback(
    async (msg: Message) => {
      if (msg.direction !== "out") {
        throw new Error("该消息不支持重试发送");
      }
      const retryStartEpoch = sessionEpochRef.current;
      const retryWsEpoch = workspaceEpochRef.current;
      const retryWriteToken = activeWriteTokenRef.current;
      const key = msg.groupId ?? String(msg.contactId);
      // P1-11 & NEW2-P1-01 & NEW2-P1-03: 支持失败/部分送达的附件消息从本机已校验加密副本流式重试发送（O(1) 内存，取消绝不删原消息）
      const att = parseAttachmentMessage(msg.body);
      if (att) {
        if (att.cancelled) {
          throw new Error("该文件上传已取消，请重新选择原文件发送");
        }
        const sid = att.storageId ?? att.fileId;
        const info = await tauri.attachmentInfo(sid).catch(() => ({ exists: false, size: 0, verified: false }));
        if (!info.exists || info.verified === false) {
          throw new Error("本机未保留该失败附件的完整副本，请重新选择原文件发送");
        }
        const contact = msg.contactId !== null ? contactsRef.current.find((c) => c.id === msg.contactId) : undefined;
        const group = msg.groupId ? groupsRef.current.find((g) => g.id === msg.groupId) : undefined;
        if (!contact && !group) throw new Error("原会话已不存在，无法重试发送附件");
        if (!isLocalCryptoReady()) throw new Error("私钥未解锁，无法读取本地加密附件");

        // NEW2-P1-03: 有界单块背压拉取流（恒定 ~192–256 KiB 内存，绝不将整件明文累积进内存 Blob）
        const retryAbort = new AbortController();
        let queuedChunk: Uint8Array | null = null;
        let producerDone = false;
        let producerErr: unknown = null;
        let wakeConsumer: (() => void) | null = null;
        let wakeProducer: (() => void) | null = null;

        const notifyConsumer = () => {
          const fn = wakeConsumer;
          wakeConsumer = null;
          fn?.();
        };
        const notifyProducer = () => {
          const fn = wakeProducer;
          wakeProducer = null;
          fn?.();
        };

        const producerPromise = (async () => {
          try {
            await streamDecryptLocalAttachment(
              sid,
              null,
              async (offset, length) => {
                const res = await tauri.attachmentReadChunk(sid, offset, length);
                return {
                  bytes: res.dataB64 ? unb64(res.dataB64) : new Uint8Array(0),
                  totalSize: res.totalSize,
                  eof: res.eof,
                };
              },
              async (plain) => {
                if (retryAbort.signal.aborted) throw new Error("已中止读取附件");
                queuedChunk = new Uint8Array(plain);
                notifyConsumer();
                await new Promise<void>((resolve) => {
                  if (queuedChunk === null || retryAbort.signal.aborted) {
                    resolve();
                    return;
                  }
                  wakeProducer = resolve;
                });
              },
              {
                requireEncrypted: "format" in info && (info.format === "pga2" || info.format === "pga1"),
                expectedPlainSize: att.size,
                expectedSha256: att.sha256,
                signal: retryAbort.signal,
                decryptFrame: (s, idx, frameBytes, opts) =>
                  pqSession.decryptLocalAttachmentChunkWithSession(null, s, idx, frameBytes, opts),
              },
            );
          } catch (e) {
            producerErr = e;
          } finally {
            producerDone = true;
            notifyConsumer();
          }
        })();

        const pullRaw = async (): Promise<Uint8Array | null> => {
          for (;;) {
            if (queuedChunk !== null) {
              const out = queuedChunk;
              queuedChunk = null;
              notifyProducer();
              return out;
            }
            if (producerDone) {
              if (producerErr) throw producerErr;
              return null;
            }
            await new Promise<void>((resolve) => {
              wakeConsumer = resolve;
            });
          }
        };

        let leftover = new Uint8Array(0);
        const totalChunksExpected = totalChunksForSize(att.size, FILE_CHUNK_SIZE);
        let consumedBytes = 0;

        const streamReadChunk = async (idx: number): Promise<Uint8Array> => {
          if (att.size === 0 && idx === 0) {
            // 仍消费流以完成空件 57B PGA2 认证终帧完整性核验
            while ((await pullRaw()) !== null) {
              /* 消费空块直到校验结束 */
            }
            return new Uint8Array(0);
          }
          const want = Math.min(FILE_CHUNK_SIZE, Math.max(0, att.size - consumedBytes));
          const out = new Uint8Array(want);
          let filled = 0;
          while (filled < want) {
            if (leftover.byteLength === 0) {
              const next = await pullRaw();
              if (next === null) break;
              leftover = next;
            }
            const take = Math.min(want - filled, leftover.byteLength);
            out.set(leftover.subarray(0, take), filled);
            leftover = leftover.subarray(take);
            filled += take;
          }
          consumedBytes += filled;
          if (idx === totalChunksExpected - 1) {
            // 排空尾部以触发 streamDecryptLocalAttachment 的整文件长度与 SHA-256 校验
            while ((await pullRaw()) !== null) {
              /* wait for producer finalize */
            }
          }
          return filled === want ? out : out.subarray(0, filled);
        };

        let res:
          | {
              fileId: string;
              storageId?: string;
              offlineBlob?: Blob;
              offlineFileName?: string;
              exportedPath?: string | null;
              cancelled?: boolean;
              localCopyReady?: boolean;
            }
          | undefined;
        try {
          res = await sendFileRef.current(
            { contact, group },
            {
              name: att.name,
              type: att.mime,
              size: att.size,
              sha256: att.sha256,
              streamReadChunk,
            },
            { caption: att.caption, createdAt: msg.createdAt },
          );
        } finally {
          retryAbort.abort();
          queuedChunk = null;
          notifyProducer();
          await producerPromise.catch(() => {});
        }

        const isRetrySessionAlive = () =>
          sessionEpochRef.current === retryStartEpoch &&
          activeWriteTokenRef.current === retryWriteToken &&
          unlockedRef.current;

        // NEW2-P1-01 & NEW3-P1-01 & Round-5 Important 1:
        // 离线取消、流式重发期间会话锁定/切身份、或新本机副本终验失败（localCopyReady === false）时，
        // 绝不删除旧消息或回收唯一的旧已验证附件槽位！
        if (!res || res.cancelled || res.localCopyReady === false || !isRetrySessionAlive()) {
          return;
        }

        try {
          await withSameSessionEpochRetry(retryStartEpoch, retryWriteToken, retryWsEpoch, (ep) =>
            tauri.messageDelete(msg.id, ep || undefined, retryWriteToken ?? undefined),
          );
        } catch (delErr) {
          if (isRetrySessionAlive()) {
            toast(
              `新消息已发送，但删除旧消息记录失败，已保留原附件副本防断链：${delErr instanceof Error ? delErr.message : String(delErr)}`,
              "error",
            );
          }
          return;
        }
        if (!isRetrySessionAlive()) return;
        const nextMessagesMap: Record<string, Message[]> = {
          ...messagesRef.current,
          [key]: (messagesRef.current[key] ?? []).filter((x) => x.id !== msg.id),
        };
        messagesRef.current = nextMessagesMap;
        setMessages((m) => ({
          ...m,
          [key]: (m[key] ?? []).filter((x) => x.id !== msg.id),
        }));
        // 若旧槽位不再被任何其他消息引用且与新槽位不同，按原会话绑定安全回收旧槽位
        if (res.storageId && res.storageId !== sid && isRetrySessionAlive()) {
          let stillReferenced = false;
          for (const list of Object.values(nextMessagesMap)) {
            for (const mItem of list) {
              if (mItem.id === msg.id) continue;
              const otherAtt = parseAttachmentMessage(mItem.body);
              if (otherAtt && (otherAtt.storageId === sid || otherAtt.fileId === sid)) {
                stillReferenced = true;
                break;
              }
            }
            if (stillReferenced) break;
          }
          if (!stillReferenced && isRetrySessionAlive()) {
            await withSameSessionEpochRetry(retryStartEpoch, retryWriteToken, retryWsEpoch, (ep) =>
              tauri.attachmentDelete(sid, ep || undefined, retryWriteToken ?? undefined),
            ).catch(() => {});
          }
        }
        return;
      }
      if (!msg.blocks.length) {
        throw new Error("该消息不支持重试发送");
      }
      const RETRY_FAST_REUSE_TTL_MS = 5 * 60_000;
      const curRelayUrlNorm =
        relayClientRef.current?.url ? normalizeRelayUrl(relayClientRef.current.url, { allowInsecure: true }) : null;
      const endpointVersionFor = (ep: RoomEndpoint | undefined): string | null =>
        ep ? `${ep.url}|${ep.secret}|${ep.revision ?? 0}` : null;
      const currentBundleGenForFpr = (fpr: string): number => {
        const norm = normalizeFpr(fpr);
        const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === norm);
        if (!c) return -1;
        if (contactSecurity(c.id).revoked) return -2;
        const parsed = parseContactBundle(c);
        return parsed ? (parsed.gen ?? 1) : 0;
      };
      const deleteReplacedFailedMsg = async () => {
        if (
          sessionEpochRef.current !== retryStartEpoch ||
          activeWriteTokenRef.current !== retryWriteToken ||
          !unlockedRef.current
        ) {
          return;
        }
        try {
          await withSameSessionEpochRetry(retryStartEpoch, retryWriteToken, retryWsEpoch, (ep) =>
            tauri.messageDelete(msg.id, ep, retryWriteToken ?? undefined),
          );
        } catch {
          if (
            sessionEpochRef.current === retryStartEpoch &&
            activeWriteTokenRef.current === retryWriteToken &&
            unlockedRef.current
          ) {
            toast("新消息已重发，但清理旧失败记录失败，请手动删除旧记录", "info");
          }
          return;
        }
        if (
          sessionEpochRef.current !== retryStartEpoch ||
          activeWriteTokenRef.current !== retryWriteToken ||
          !unlockedRef.current
        ) {
          return;
        }
        messagesRef.current = {
          ...messagesRef.current,
          [key]: (messagesRef.current[key] ?? []).filter((x) => x.id !== msg.id),
        };
        setMessages((m) => ({
          ...m,
          [key]: (m[key] ?? []).filter((x) => x.id !== msg.id),
        }));
      };

      if (msg.groupId) {
        const liveGroup = groupsRef.current.find((g) => g.id === msg.groupId);
        if (!liveGroup) throw new Error("该群组已不存在或已退出，无法重发");
        const ep = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === msg.groupId);
        const origTarget = outgoingTargetMapRef.current.get(msg.msgId);
        const curMembersKey = [...new Set(liveGroup.members.map((f) => normalizeFpr(f)).filter(Boolean))].sort().join(",");
        const myNormFpr = normalizeFpr(identityRef.current?.fingerprint);
        const otherFprs = [...new Set(liveGroup.members.map((f) => normalizeFpr(f)).filter((f) => f && f !== myNormFpr))];
        const allGensMatch = Boolean(
          origTarget &&
            origTarget.groupMembersKey === curMembersKey &&
            otherFprs.every((fpr) => origTarget.recipientBundleGens[fpr] === currentBundleGenForFpr(fpr)),
        );

        if (ep) {
          if (roomRuntimesRef.current[ep.id]?.status !== "online") throw new Error("群聊房间未连接");
          // I-5: 独立房间群聊重试同样强制校验 5 分钟新鲜窗口与端点版本，防止跨轮换/端点变更复用旧密文
          const canFastReuseRoom = Boolean(
            msg.blocks.length > 0 &&
              origTarget &&
              origTarget.endpointId === ep.id &&
              origTarget.endpointVersion === endpointVersionFor(ep) &&
              Date.now() - origTarget.createdAt < RETRY_FAST_REUSE_TTL_MS &&
              allGensMatch,
          );
          if (canFastReuseRoom) {
            setMessageStatusLocal(key, msg.id, "sending");
            registerPendingAck(msg.msgId, key, msg.id);
            const ok = endpointManagerRef.current?.send(ep.id, msg.msgId, msg.blocks) ?? false;
            if (!ok) {
              settlePendingAck(msg.msgId, "failed");
              throw new Error("重发失败，连接不可用");
            }
            return;
          }
          await sendGroupMessage(liveGroup, msg.body, { createdAt: msg.createdAt });
          await deleteReplacedFailedMsg();
          return;
        }

        if (relayStatus !== "online") throw new Error("中继未连接");
        // I-5: 私人中继群聊重试仅在同中继、同成员、同封装代次且在 5 分钟新鲜窗口内才复用旧密文；否则重新拉钥封装并去重替换旧记录
        const canFastReuseRelayGroup = Boolean(
          msg.blocks.length > 0 &&
            origTarget &&
            origTarget.viaRelay &&
            !origTarget.endpointId &&
            origTarget.relayUrl &&
            curRelayUrlNorm &&
            origTarget.relayUrl === curRelayUrlNorm &&
            Date.now() - origTarget.createdAt < RETRY_FAST_REUSE_TTL_MS &&
            allGensMatch &&
            !liveGroup.membershipUnverified &&
            !unverifiedImportedGroupIdsRef.current.has(liveGroup.id.toLowerCase()),
        );
        if (canFastReuseRelayGroup) {
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = relayClientRef.current?.send(msg.groupId, msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败");
          }
          return;
        }
        await sendGroupMessage(liveGroup, msg.body, { createdAt: msg.createdAt });
        await deleteReplacedFailedMsg();
        return;
      }

      if (msg.contactId !== null) {
        const contact = contactsRef.current.find((x) => x.id === msg.contactId);
        const origTarget = outgoingTargetMapRef.current.get(msg.msgId);
        const ep = endpointForContact(msg.contactId);
        const epOnline = Boolean(ep && roomRuntimesRef.current[ep.id]?.status === "online");
        const relayOnline = Boolean(relayStatus === "online" && contact?.fingerprint);

        if (!epOnline && !relayOnline) {
          throw new Error("当前没有可用的在线通道，请先重连或复制密文块手动发送");
        }
        if (contact && contactSecurity(contact.id).revoked) {
          throw new Error("该联系人身份已被吊销，禁止重发消息");
        }

        const peerFpr = normalizeFpr(contact?.fingerprint);
        const peerGenUnchanged = Boolean(
          origTarget &&
            peerFpr &&
            origTarget.recipientBundleGens[peerFpr] === currentBundleGenForFpr(peerFpr),
        );

        // P1-18 & I-5: 若重试目标线路、端点版本、中继地址或对端封装代次变更（或超出 5 分钟新鲜窗口可能已跨 WFS 轮换），重新拉钥封装并替换旧气泡
        const sameRoomRoute = Boolean(
          msg.blocks.length > 0 &&
            epOnline &&
            ep &&
            origTarget &&
            origTarget.endpointId === ep.id &&
            origTarget.endpointVersion === endpointVersionFor(ep) &&
            Date.now() - origTarget.createdAt < RETRY_FAST_REUSE_TTL_MS &&
            peerGenUnchanged,
        );
        const sameRelayRoute = Boolean(
          msg.blocks.length > 0 &&
            !epOnline &&
            relayOnline &&
            origTarget &&
            origTarget.viaRelay &&
            !origTarget.endpointId &&
            origTarget.relayUrl &&
            curRelayUrlNorm &&
            origTarget.relayUrl === curRelayUrlNorm &&
            Date.now() - origTarget.createdAt < RETRY_FAST_REUSE_TTL_MS &&
            peerGenUnchanged,
        );

        if (sameRoomRoute && ep) {
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = endpointManagerRef.current?.send(ep.id, msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败");
          }
          return;
        }
        if (sameRelayRoute && contact?.fingerprint) {
          setMessageStatusLocal(key, msg.id, "sending");
          registerPendingAck(msg.msgId, key, msg.id);
          const ok = relayClientRef.current?.send(normalizeFpr(contact.fingerprint), msg.msgId, msg.blocks) ?? false;
          if (!ok) {
            settlePendingAck(msg.msgId, "failed");
            throw new Error("重发失败");
          }
          return;
        }

        if (!contact) throw new Error("联系人不存在，无法重新签名重发");
        await sendMessageInternal(contact, msg.body, epOnline && ep ? ep.id : undefined, {
          createdAt: msg.createdAt,
        });
        await deleteReplacedFailedMsg();
        return;
      }
    },
    [contactSecurity, endpointForContact, registerPendingAck, relayStatus, sendGroupMessage, sendMessageInternal, setMessageStatusLocal, settlePendingAck, toast, withSameSessionEpochRetry],
  );

  const clearPartial = useCallback(async (msgId: string) => {
    await tauri.partialDelete(
      msgId,
      workspaceEpochRef.current || undefined,
      activeWriteTokenRef.current ?? undefined,
    );
    setPartials((ps) => ps.filter((p) => p.msgId !== msgId));
  }, []);

  // ---------- 群组 ----------

  const createGroup = useCallback(
    async (
      name: string,
      contactIds: number[],
      opts?: { expectedRelayUrl?: string; expectedConnGen?: number },
    ) => {
      const client = relayClientRef.current;
      if (relayStatus !== "online" || !client) throw new Error("创建群组需要连接服务器");
      if (opts?.expectedRelayUrl) {
        const cur = relayUrlRef.current ? normalizeRelayUrl(relayUrlRef.current, { allowInsecure: true }) : "";
        const exp = normalizeRelayUrl(opts.expectedRelayUrl, { allowInsecure: true });
        if (cur !== exp) throw new Error("中继连接已切换，请重新确认群成员后再创建");
      }
      if (opts?.expectedConnGen !== undefined && relayConnGenRef.current !== opts.expectedConnGen) {
        throw new Error("中继连接已切换，请重新确认群成员后再创建");
      }
      const members = contactIds
        .map((id) => contactsRef.current.find((c) => c.id === id))
        .filter((c): c is Contact => !!c && !!c.fingerprint)
        .map((c) => normalizeFpr(c.fingerprint));
      if (members.length === 0) throw new Error("请至少选择一位联系人");
      const ok = client.groupCreate(name.trim(), members);
      if (!ok) throw new Error("连接不可用");
      toast("已发送建群请求", "info");
    },
    [relayStatus, toast],
  );

  const addGroupMember = useCallback(
    async (groupId: string, contactId: number) => {
      if (relayStatus !== "online") throw new Error("邀请成员需要连接服务器");
      const c = contactsRef.current.find((x) => x.id === contactId);
      if (!c?.fingerprint) throw new Error("该联系人没有指纹");
      const ok = relayClientRef.current?.groupAdd(groupId, normalizeFpr(c.fingerprint)) ?? false;
      if (!ok) throw new Error("连接不可用");
    },
    [relayStatus],
  );

  const leaveGroup = useCallback(
    async (groupId: string, opts?: RemoveRoomOptions) => {
      const boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === groupId);
      if (boundEp) {
        await removeRoomEndpoint(boundEp.id, {
          leaveServer: opts?.leaveServer ?? true,
          deleteHistory: opts?.deleteHistory ?? false,
        });
        return;
      }
      if (relayStatus !== "online") throw new Error("退群需要连接服务器");
      const ok = relayClientRef.current?.groupLeave(groupId) ?? false;
      if (!ok) throw new Error("连接不可用");
    },
    [relayStatus, removeRoomEndpoint],
  );

  const isOnline = useCallback(
    (fpr: string | null | undefined) => {
      const norm = normalizeFpr(fpr);
      if (!norm) return false;
      if (onlineFprs.some((f) => normalizeFpr(f) === norm)) return true;
      for (const rt of Object.values(roomRuntimes)) {
        if (rt.status === "online" && rt.onlineFprs.some((f) => normalizeFpr(f) === norm)) return true;
      }
      return false;
    },
    [onlineFprs, roomRuntimes],
  );

  const cancelFileTransfer = useCallback(
    (transferKey: string) => {
      const existingTracker = pendingAttachmentDeliveryRef.current.get(transferKey);
      // I-6: 若附件已收齐服务端 ACK 进入 queued 等待对方上线阶段，取消操作不得误清已落定的投递回执追踪器
      if (existingTracker && !existingTracker.sending) {
        return;
      }
      tombstonedStorageIdsRef.current.add(transferKey);
      void clearPendingAttachmentDelivery(transferKey, { persist: true });
      const pendingTimer = bypassDownloadRetryTimersRef.current.get(transferKey);
      if (pendingTimer) {
        clearTimeout(pendingTimer);
        bypassDownloadRetryTimersRef.current.delete(transferKey);
      }
      bypassDownloadQueueRef.current = bypassDownloadQueueRef.current.filter(
        (q) => q.storageId !== transferKey && q.entry.manifest.fileId !== transferKey,
      );
      const ctrl = fileAbortersRef.current.get(transferKey);
      let matchedIncomingSid: string | null = null;
      let matchedIncomingFileId: string | null = null;
      for (const [sid, st] of incomingFilesRef.current.entries()) {
        if (sid === transferKey || st.manifest.fileId === transferKey) {
          matchedIncomingSid = sid;
          matchedIncomingFileId = st.manifest.fileId;
          break;
        }
      }
      if (ctrl) {
        ctrl.abort();
        fileAbortersRef.current.delete(transferKey);
        if (matchedIncomingSid) {
          // CLIENT-1: 取消在途入站大对象旁路下载时彻底清理 incomingFilesRef、file_transfers（不滞留 fileKeyB64）及半成品分片，
          // 防止下次解锁复活下载或留下失效的「重试下载」按钮
          tombstonedStorageIdsRef.current.add(matchedIncomingSid);
          if (matchedIncomingFileId) {
            tombstonedStorageIdsRef.current.add(matchedIncomingFileId);
            fileAbortersRef.current.delete(matchedIncomingFileId);
          }
          fileAbortersRef.current.delete(matchedIncomingSid);
          incomingFilesRef.current.delete(matchedIncomingSid);
          const cancelWsEpoch = workspaceEpochRef.current || undefined;
          const cancelWriteToken = activeWriteTokenRef.current ?? undefined;
          void tauri.fileTransferDelete(matchedIncomingSid, cancelWsEpoch, cancelWriteToken).catch(() => {});
          void tauri.attachmentDelete(matchedIncomingSid, cancelWsEpoch, cancelWriteToken).catch(() => {});
          updateFileTransfer(matchedIncomingSid, {
            stage: "error",
            status: "cancelled",
            canRetryDownload: false,
            error: "已取消下载",
          });
          return;
        }
        updateFileTransfer(transferKey, {
          stage: "error",
          status: "cancelled",
          canRetryDownload: false,
          error: "已取消上传",
        });
        return;
      }
      // P1-07/P1-12/R3-P2-01: 同时支持取消进行中的同步图片接收与普通文件接收并持久化墓碑
      for (const [imgKey, st] of [...incomingSyncImagesRef.current.entries()]) {
        if (imgKey === transferKey || st.localStorageId === transferKey || st.fileId === transferKey) {
          tombstonedStorageIdsRef.current.add(imgKey);
          tombstonedStorageIdsRef.current.add(st.localStorageId);
          tombstonedStorageIdsRef.current.add(st.fileId);
          zeroizeBytes(st.fileKey);
          incomingSyncImagesRef.current.delete(imgKey);
          const cancelWsEpoch = workspaceEpochRef.current || undefined;
          const cancelWriteToken = activeWriteTokenRef.current ?? undefined;
          const cancelStartEpoch = sessionEpochRef.current;
          // R7-P2-01 防御纵深：确保同步图片墓碑持久化成功后再删除本地传输检查点与残余附件
          void persistSyncImgTombstones([imgKey, st.localStorageId, st.fileId], {
            startEpoch: cancelStartEpoch,
            wsEpoch: cancelWsEpoch ?? "",
            writeToken: cancelWriteToken ?? null,
          }).then(
            () => {
              if (
                sessionEpochRef.current !== cancelStartEpoch ||
                activeWriteTokenRef.current !== (cancelWriteToken ?? null)
              ) {
                return;
              }
              void tauri.fileTransferDelete(st.localStorageId, cancelWsEpoch, cancelWriteToken).catch(() => {});
              void tauri.attachmentDelete(st.localStorageId, cancelWsEpoch, cancelWriteToken).catch(() => {});
            },
            () => {},
          );
          updateFileTransfer(st.localStorageId, { stage: "error", status: "cancelled", error: "已取消接收" });
          return;
        }
      }
      for (const [sid, st] of incomingFilesRef.current.entries()) {
        if (sid === transferKey || st.manifest.fileId === transferKey) {
          tombstonedStorageIdsRef.current.add(sid);
          tombstonedStorageIdsRef.current.add(st.manifest.fileId);
          incomingFilesRef.current.delete(sid);
          const cancelWsEpoch = workspaceEpochRef.current || undefined;
          const cancelWriteToken = activeWriteTokenRef.current ?? undefined;
          void tauri.fileTransferDelete(sid, cancelWsEpoch, cancelWriteToken).catch(() => {});
          void tauri.attachmentDelete(sid, cancelWsEpoch, cancelWriteToken).catch(() => {});
          updateFileTransfer(sid, { stage: "error", status: "cancelled", canRetryDownload: false, error: "已取消接收" });
          return;
        }
      }
      updateFileTransfer(transferKey, { stage: "error", status: "cancelled", error: "已取消传输" });
    },
    [persistSyncImgTombstones, updateFileTransfer],
  );

  const sendFile = useCallback(
    async (
      target: {
        contact?: Contact;
        group?: Group;
        preferredEndpointId?: string;
        expectedSenderFpr?: string;
        expectedPeerFpr?: string;
      },
      file:
        | File
        | { name: string; type?: string; data: Blob | Uint8Array }
        | {
            name: string;
            type?: string;
            size: number;
            sha256?: string;
            streamReadChunk: (idx: number) => Promise<Uint8Array>;
          },
      opts: { caption?: string; autoDownloadOffline?: boolean; createdAt?: number } = {},
    ): Promise<{
      fileId: string;
      storageId?: string;
      offlineBlob?: Blob;
      offlineFileName?: string;
      exportedPath?: string | null;
      cancelled?: boolean;
      localCopyReady?: boolean;
      deliveryKind?: "native" | "fsa" | "blob-download";
    }> => {
      if (!unlocked || !identityRef.current || !isLocalCryptoReady()) throw new Error("私钥未解锁");
      if (identityRevoked(identityRef.current)) throw new Error("本身份已被吊销，无法发送文件");
      const { contact, group, preferredEndpointId, expectedSenderFpr, expectedPeerFpr } = target;
      if (!contact && !group) throw new Error("未指定文件接收对象");
      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      if (expectedSenderFpr && normalizeFpr(expectedSenderFpr) !== myFpr) {
        throw new Error("身份已切换，已取消原会话的文件发送");
      }

      const startEpoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const isStreamInput = "streamReadChunk" in file;
      const source: Blob | Uint8Array | null = isStreamInput ? null : "data" in file ? file.data : file;
      const safeName = sanitizeFileName(file.name);
      const mime = (file.type || "application/octet-stream").trim() || "application/octet-stream";
      const size = isStreamInput ? file.size : sourceByteLength(source!);
      const totalChunks = totalChunksForSize(size, FILE_CHUNK_SIZE);
      const fileId = generateFileId();
      const fileKey = generateFileKey();
      const convKey = group ? `g:${group.id}` : `c:${contact!.id}`;
      // P1-10: 按发送者 + 会话范围隔离本机存储槽
      const storageId = deriveLocalStorageId(myFpr, fileId, { conversationKey: convKey });

      // 解析加密目标与网络线路
      let boundEp: RoomEndpoint | undefined;
      let boundOnline = false;
      let legacyOnline = false;
      let relayTarget: string | null = null;
      let roomId: string | undefined;
      let pqRecipients: Array<{ fpr: string; bundle: BundleV2 }> = [];
      let pgpArmors: string[] = [];
      let activeRecipientFprs: string[] = [];
      let boundRelayClient: RelayClient | null = null;
      let boundRelayUrl: string | null = null;
      let boundRelayConnGen: number | null = null;
      let boundRelaySessionGen: number | null = null;
      let relayBindingBroken = false;

      let expectedLiveGroupId: string | null = null;
      let expectedGroupMembersKey: string | null = null;
      const computeGroupMembersKey = (members: string[]) =>
        [...new Set(members.map((f) => normalizeFpr(f)).filter(Boolean))].sort().join(",");
      const assertLiveGroupStillMatches = () => {
        if (!expectedLiveGroupId || expectedGroupMembersKey === null) return;
        const cur = groupsRef.current.find((g) => g.id === expectedLiveGroupId);
        if (!cur) throw new Error("群组在发送文件期间已退出或被删除，已中止发送");
        if (!boundEp && (cur.membershipUnverified || unverifiedImportedGroupIdsRef.current.has(cur.id.toLowerCase()))) {
          throw new Error("群组成员状态尚未核验，已中止发送文件");
        }
        if (computeGroupMembersKey(cur.members) !== expectedGroupMembersKey) {
          throw new Error("群成员列表在加密文件期间已变更，已取消发送，请重试");
        }
      };

      const bindRelayTransportSnapshot = () => {
        if (!legacyOnline || boundOnline) return;
        const client = relayClientRef.current;
        if (!client || client.status !== "online") {
          throw new Error("中继连接已断开，请先重连后再发送文件");
        }
        boundRelayClient = client;
        boundRelayUrl = client.url ? normalizeRelayUrl(client.url, { allowInsecure: true }) : null;
        boundRelayConnGen = client.getConnectionGen();
        boundRelaySessionGen = relayConnGenRef.current;
      };

      const isRelayBindingBroken = (): boolean => {
        if (relayBindingBroken) return true;
        if (!legacyOnline || boundOnline) return false;
        if (
          !boundRelayClient ||
          relayClientRef.current !== boundRelayClient ||
          relayConnGenRef.current !== boundRelaySessionGen ||
          boundRelayClient.getConnectionGen() !== boundRelayConnGen
        ) {
          return true;
        }
        if (boundRelayUrl !== null) {
          const curUrl = boundRelayClient.url
            ? normalizeRelayUrl(boundRelayClient.url, { allowInsecure: true })
            : "";
          if (curUrl !== boundRelayUrl) return true;
        }
        return false;
      };

      const assertBoundRelayUnchanged = () => {
        if (isRelayBindingBroken()) {
          relayBindingBroken = true;
          throw new Error("中继连接已切换或断开，文件上传已中止，请重试");
        }
      };

      if (contact) {
        const peerFpr = normalizeFpr(expectedPeerFpr || contact.fingerprint);
        // I-3: 按数字 ID 与指纹联合核对联系人，严禁在跨身份后将旧指纹与新身份中同 ID 的不同联系人混用
        const initialMatchedContact = contactsRef.current.find(
          (c) => c.id === contact.id && (!peerFpr || normalizeFpr(c.fingerprint) === peerFpr),
        );
        if (!initialMatchedContact) {
          throw new Error("当前会话联系人已变更或不存在，文件发送已中止");
        }
        boundEp = endpointForContact(initialMatchedContact.id, preferredEndpointId);
        boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
        legacyOnline = !boundOnline && relayStatus === "online" && !!peerFpr;
        if (legacyOnline) {
          bindRelayTransportSnapshot();
          // I-1: 经私人中继发文件前刷新联系人更高代次密钥束
          if (peerFpr) {
            await ensureFreshContactBundlesForRelaySend([peerFpr], boundRelayClient);
            if (
              sessionEpochRef.current !== startEpoch ||
              activeWriteTokenRef.current !== writeToken ||
              !unlockedRef.current ||
              !identityRef.current
            ) {
              throw new Error("会话已锁定或已切换，文件发送已中止");
            }
            assertBoundRelayUnchanged();
          }
        }
        const liveContact = contactsRef.current.find(
          (c) => c.id === initialMatchedContact.id && (!peerFpr || normalizeFpr(c.fingerprint) === peerFpr),
        );
        if (!liveContact) {
          throw new Error("当前会话联系人已变更或已删除，文件发送已中止");
        }
        if (!liveContact.publicKey) {
          throw new Error("该联系人还没有公钥，无法加密文件");
        }
        const sec = contactSecurity(liveContact.id);
        if (sec.revoked) {
          throw new Error(`该联系人身份已被吊销（${sec.revoked.reason || "安全吊销"}），禁止发送`);
        }
        const inspection = inspectKeyMaterial(liveContact.publicKey);
        if (inspection.kind === "invalid" || inspection.kind === "empty") {
          throw new Error("该联系人的公钥数据无效，无法加密");
        }
        activeRecipientFprs = [peerFpr];
        if (inspection.kind === "bundle-v2") {
          pqRecipients = [{ fpr: peerFpr, bundle: inspection.bundle }];
          pgpArmors = [inspection.bundle.pgp];
        } else {
          pgpArmors = [inspection.pgpArmor];
        }
        relayTarget = legacyOnline ? peerFpr : null;
        roomId =
          boundOnline && boundEp
            ? roomContextId(boundEp)
            : legacyOnline
              ? relayDmContextId(myFpr, peerFpr)
              : undefined;
      } else if (group) {
        // P1-03: 群文件发送始终按 group.id 从最新权威 groupsRef.current 解析成员名单，绝不信任调用方传入的过期 group 对象
        const liveGroup = groupsRef.current.find((g) => g.id === group.id);
        if (!liveGroup) {
          throw new Error("该群组已不存在或已退出，无法发送文件");
        }
        boundEp = roomEndpointsRef.current.find((e) => e.mode === "group" && e.groupId === liveGroup.id);
        boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
        if (boundEp) {
          if (!boundOnline) {
            throw new Error("该群聊房间未连接，请先重连房间节点");
          }
        } else if (relayStatus !== "online") {
          throw new Error("群聊发送文件需要连接服务器");
        } else if (
          liveGroup.membershipUnverified ||
          unverifiedImportedGroupIdsRef.current.has(liveGroup.id.toLowerCase())
        ) {
          // P1-03: 历史导入未核验群组同样禁止发送文件
          throw new Error("该群组来自历史导入，尚未收到私人中继的最新成员状态，暂禁止发送文件；请等待重连同步最新群成员后再试");
        }
        expectedLiveGroupId = liveGroup.id;
        expectedGroupMembersKey = computeGroupMembersKey(liveGroup.members);
        const otherFprs = [...new Set(liveGroup.members.map((f) => normalizeFpr(f)).filter((fpr) => fpr && fpr !== myFpr))];
        if (otherFprs.length === 0) {
          throw new Error("群房间里目前只有你，先邀请其他成员加入");
        }
        legacyOnline = !boundEp;
        if (legacyOnline) {
          bindRelayTransportSnapshot();
          // I-1: 经私人中继群发文件前刷新全部成员更高代次密钥束
          await ensureFreshContactBundlesForRelaySend(otherFprs, boundRelayClient);
          if (
            sessionEpochRef.current !== startEpoch ||
            activeWriteTokenRef.current !== writeToken ||
            !unlockedRef.current ||
            !identityRef.current
          ) {
            throw new Error("会话已锁定或已切换，文件发送已中止");
          }
          assertBoundRelayUnchanged();
          assertLiveGroupStillMatches();
        }
        for (const fpr of otherFprs) {
          const c = contactsRef.current.find((x) => normalizeFpr(x.fingerprint) === fpr);
          if (!c || !c.publicKey) {
            throw new Error(`成员 ${fpr.slice(0, 8)} 尚无公钥，等待其同步后重试`);
          }
          if (contactSecurity(c.id).revoked) continue;
          const inspection = inspectKeyMaterial(c.publicKey);
          if (inspection.kind === "invalid" || inspection.kind === "empty") {
            throw new Error(`成员「${c.name}」密钥束异常，已拒绝发送`);
          }
          activeRecipientFprs.push(fpr);
          if (inspection.kind === "bundle-v2") {
            pqRecipients.push({ fpr, bundle: inspection.bundle });
            pgpArmors.push(inspection.bundle.pgp);
          } else {
            pgpArmors.push(inspection.pgpArmor);
          }
        }
        if (activeRecipientFprs.length === 0) {
          throw new Error("群内无有效可加密成员");
        }
        relayTarget = !boundEp ? liveGroup.id : null;
        roomId = boundEp ? roomContextId(boundEp) : `relay-group:${liveGroup.id}`;
      }

      const viaNetwork = boundOnline || legacyOnline;
      const offlineFileName = `${safeName}.pigeon-file`;
      const estimatedOfflineBytes = Math.ceil(size * 1.45) + totalChunks * 128 + 16_384;

      // P0-09 & P1-13: 离线文件发送前先打开流式保存通道（含浏览器内存回退预检）；若用户取消保存对话框，直接返回且不伪造成功消息
      let exportWriter: Awaited<ReturnType<typeof openStreamingExport>> = null;
      if (!viaNetwork && opts.autoDownloadOffline !== false) {
        exportWriter = await openStreamingExport(
          offlineFileName,
          "application/x-ndjson;charset=utf-8",
          estimatedOfflineBytes,
        );
        if (!exportWriter) {
          return { fileId, storageId, offlineFileName, exportedPath: null, cancelled: true };
        }
      } else if (!viaNetwork && opts.autoDownloadOffline === false && estimatedOfflineBytes > MAX_MEMORY_FALLBACK_EXPORT_BYTES) {
        throw new Error(
          `离线内存导出超出安全上限（${Math.round(MAX_MEMORY_FALLBACK_EXPORT_BYTES / 1024 / 1024)} MiB），请使用流式落盘导出`,
        );
      }

      const netLimits =
        boundOnline && boundEp
          ? (roomRuntimesRef.current[boundEp.id]?.limits ?? boundEp.limits ?? DEFAULT_NET_LIMITS)
          : { maxBlocks: 120, maxBlockBytes: 7800, maxBodyBytes: 900_000, syncMaxBytes: 900_000 };

      const sealPayloadText = async (
        payloadText: string,
        packetMsgId: string,
        nowMs?: number,
      ): Promise<Uint8Array> => {
        assertLiveGroupStillMatches();
        if (pqMetaRef.current && pqSession.isPqUnlocked() && pqRecipients.length === activeRecipientFprs.length) {
          const myBundle = myBundleRef.current ?? (await refreshMyBundle());
          assertLiveGroupStillMatches();
          const seal = await pqSession.sealV2WithActive(payloadText, myFpr, pqRecipients, {
            bundle: myBundle,
            ctx: { roomId, msgId: packetMsgId, recipients: activeRecipientFprs },
            ...(nowMs !== undefined ? { nowMs } : {}),
            padBucket: settingsRef.current.padSealedMessages !== false,
          });
          assertLiveGroupStillMatches();
          return sealToBytes(seal);
        }
        const encoded = pgp.encodePgpContext({
          text: payloadText,
          from: myFpr,
          roomId,
          msgId: packetMsgId,
          recipients: activeRecipientFprs,
          ...(nowMs !== undefined ? { ts: nowMs } : {}),
        });
        const out =
          pgpArmors.length === 1
            ? await pgp.encryptFor(encoded, pgpArmors[0])
            : await pgp.encryptForMany(encoded, pgpArmors);
        assertLiveGroupStillMatches();
        return out;
      };

      const abortCtrl = new AbortController();
      fileAbortersRef.current.set(storageId, abortCtrl);
      fileAbortersRef.current.set(fileId, abortCtrl);
      if (boundRelayClient) {
        outboundRelayAbortersRef.current.set(storageId, {
          client: boundRelayClient,
          abortCtrl,
          markRelaySwitched: () => {
            relayBindingBroken = true;
          },
        });
      }
      beginActiveFileTransfer();
      let allPacketsAcked = false;
      const checkAborted = () => {
        if (
          sessionEpochRef.current !== startEpoch ||
          activeWriteTokenRef.current !== writeToken ||
          !isLocalCryptoReady() ||
          tombstonedStorageIdsRef.current.has(storageId)
        ) {
          throw new Error("已取消上传");
        }
        if (!allPacketsAcked) {
          assertBoundRelayUnchanged();
        }
        if (abortCtrl.signal.aborted) {
          throw new Error("已取消上传");
        }
      };

      updateFileTransfer(storageId, {
        initial: {
          fileId,
          storageId,
          contactId: contact ? contact.id : null,
          groupId: group ? group.id : null,
          name: safeName,
          mime,
          size,
          direction: "out",
          completedChunks: 0,
          totalChunks,
          stage: "hashing",
          status: "sending",
          error: null,
        },
      });

      const msgKey = group ? group.id : String(contact!.id);
      let msg: Message | null = null;
      let msgRecordId: number | null = null;
      let attachmentDesc: AttachmentDescriptor | null = null;
      let overallStatus: Message["status"] = "sent";
      let verifiedLocalReady = false;
      let sentPacketCount = 0;
      const queuedPacketMsgIds: string[] = [];
      const manifestMsgId = randomMsgId();
      const markAllPacketsAckedNow = () => {
        // I-6: 末包刚获服务端 ACK 即刻解除传输层断线/换线绑定并同步收口 tracker.sending=false，
        // 确保后续任何时刻（含 0ms 后立刻断线或流式终验期间）disconnectRelay 绝不误清追踪器或降级已受理消息
        allPacketsAcked = true;
        outboundRelayAbortersRef.current.delete(storageId);
        if (verifiedLocalReady) {
          if (fileAbortersRef.current.get(storageId) === abortCtrl) fileAbortersRef.current.delete(storageId);
          if (fileAbortersRef.current.get(fileId) === abortCtrl) fileAbortersRef.current.delete(fileId);
        }
        const tr = pendingAttachmentDeliveryRef.current.get(storageId);
        if (tr && tr.sending) {
          const rem = new Set<string>();
          for (const id of queuedPacketMsgIds) {
            if (!tr.deliveredMsgIds.has(id) && !earlyDeliveredReceiptsRef.current.has(id)) {
              rem.add(id);
            }
          }
          tr.sending = false;
          tr.remainingQueuedMsgIds = rem;
        }
      };
      const fileSentAt =
        typeof opts.createdAt === "number" && Number.isSafeInteger(opts.createdAt) && opts.createdAt > 0
          ? opts.createdAt
          : Date.now();
      try {
        // 1. 流式计算整文件 SHA-256（恒定 ~192 KiB 内存，支持取消中断，P1-12）
        // 若为网络发送且普通数据源，先同步写好并复核本地 PGA2 副本，确保中途断网失败后仍保留可用重试副本（P1-11）
        let fileSha256: string;
        if (isStreamInput) {
          if (!file.sha256) {
            throw new Error("流式附件重发缺少原始 SHA-256 摘要");
          }
          fileSha256 = file.sha256.toLowerCase();
        } else if (viaNetwork) {
          const hasher = nobleSha256.create();
          for (let idx = 0; idx < totalChunks; idx++) {
            checkAborted();
            const slice = await readSliceBytes(source!, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
            checkAborted();
            hasher.update(slice);
            const localEncSlice = await pqSession.encryptLocalAttachmentChunkWithSession(
              null,
              storageId,
              idx,
              slice,
              totalChunks,
            );
            checkAborted();
            await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
              tauri.attachmentPutChunk(
                storageId,
                idx,
                bytesToBase64(localEncSlice),
                ep,
                writeToken ?? undefined,
              ),
            );
          }
          fileSha256 = toHex(hasher.digest());
          checkAborted();
          await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
            tauri.attachmentAssemble(storageId, totalChunks, ep, writeToken ?? undefined),
          );
          checkAborted();
          const preVerified = await verifyAssembledFileIntegrity(storageId, size, fileSha256, totalChunks);
          checkAborted();
          if (!preVerified) {
            throw new Error("本地附件副本写入后完整性复核失败");
          }
          await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
            tauri.attachmentMarkVerified(
              storageId,
              {
                format: "pga2",
                plainSize: size,
                sha256: fileSha256,
                totalChunks,
              },
              ep,
              writeToken ?? undefined,
            ),
          );
          verifiedLocalReady = true;
        } else {
          fileSha256 = await hashSourceStreaming(source!, FILE_CHUNK_SIZE, abortCtrl.signal);
          checkAborted();
        }

        attachmentDesc = {
          fileId,
          storageId,
          name: safeName,
          mime,
          size,
          sha256: fileSha256,
          totalChunks,
          ...(opts.caption?.trim() ? { caption: opts.caption.trim() } : {}),
          ...(exportWriter?.deliveryKind ? { deliveryKind: exportWriter.deliveryKind } : {}),
        };
        const descBody = encodeAttachmentMessage(attachmentDesc);

        // M-2 & I-2: 网络上传且本地副本已验证就绪时，在 POST /blobs 前即落库展示 sending 附件气泡，
        // 既在 HTTP 上传等待期间立即可见取消入口，也确保中途切换中继中止后可直接在失败气泡上点击重试。
        if (viaNetwork && verifiedLocalReady) {
          const encSendDescBodyEarly = await encryptMessageBody(descBody);
          checkAborted();
          const savedMsgEarly = await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
            tauri.messageAdd(
              {
                contactId: contact ? contact.id : null,
                groupId: group ? group.id : null,
                direction: "out",
                body: encSendDescBodyEarly,
                msgId: manifestMsgId,
                blocks: [],
                signatureOk: true,
                status: "sending",
                senderFpr: myFpr,
                channel: boundOnline && boundEp ? "room" : legacyOnline ? "relay" : "offline",
                createdAt: fileSentAt,
              },
              ep,
              writeToken ?? undefined,
            ),
          );
          msg = { ...savedMsgEarly, body: descBody };
          msgRecordId = msg.id;
          checkAborted();
          upsertMessageInState(msgKey, msg);
        }

        updateFileTransfer(storageId, { stage: "transferring", status: "sending" });

        // 可选加密大对象旁路（CF R2 / Rust 磁盘）：仅对大于单片 192 KiB 的多片文件且开启设置时启用，
        // 既避免小文件额外 HTTP 往返并保持对旧版客户端小图/小文件的天然互通，又对大文件节省中继离线队列配额；
        // 上传失败时复用已加密分片 seamlessly 回退 WS 分片直投（绝不重复消费一次性重发流）；
        // I-2: 全程严格绑定初始 boundRelayClient，中继切换/断开时立即中止，绝不将 A 的 Blob 清单发往 B！
        let blobBypassPointer: BlobBypassPointer | undefined;
        let streamVerifiedViaBypass = false;
        let bypassPackedChunks: PackedBlobChunk[] | null = null;
        let bypassWroteLocalChunks = false;
        const activeRelayClient = boundRelayClient as RelayClient | null;
        const activeRelayToken = activeRelayClient?.getActiveToken() ?? null;
        const estimatedPgb1Bytes = 8 + size + totalChunks * 48;
        if (
          viaNetwork &&
          settingsRef.current.useRelayBlobBypass !== false &&
          size > FILE_CHUNK_SIZE &&
          activeRelayClient &&
          activeRelayToken &&
          activeRelayClient.url &&
          activeRelayClient.blobBypassEnabled &&
          activeRelayClient.blobMaxBytes > 0 &&
          estimatedPgb1Bytes <= activeRelayClient.blobMaxBytes &&
          estimatedPgb1Bytes <= Math.min(MAX_BLOB_BYPASS_BYTES, MAX_INFLIGHT_BYPASS_BYTES)
        ) {
          // CLIENT-4: 本地流式读取、PGA2 落盘与逐片加密放在外层直接抛错（严禁被旁路网络 try/catch 吞掉，
          // 否则 isStreamInput 一次性流中途失败后回退会发出错位/0字节损坏分片！）。
          const packedChunks: PackedBlobChunk[] = [];
          const bypassStreamHasher = isStreamInput ? nobleSha256.create() : null;
          for (let idx = 0; idx < totalChunks; idx++) {
            checkAborted();
            const slice = isStreamInput
              ? await file.streamReadChunk(idx)
              : await readSliceBytes(source!, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
            checkAborted();
            if (bypassStreamHasher) bypassStreamHasher.update(slice);
            if (!verifiedLocalReady) {
              const localEncSlice = await pqSession.encryptLocalAttachmentChunkWithSession(
                null,
                storageId,
                idx,
                slice,
                totalChunks,
              );
              checkAborted();
              await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
                tauri.attachmentPutChunk(
                  storageId,
                  idx,
                  bytesToBase64(localEncSlice),
                  ep,
                  writeToken ?? undefined,
                ),
              );
              checkAborted();
            }
            const encRaw = encryptFileChunkRaw({
              fileKey,
              fileId,
              idx,
              totalChunks,
              fileSha256,
              plaintext: slice,
            });
            packedChunks.push({ idx, nonce: encRaw.nonce, ciphertext: encRaw.ciphertext });
          }
          if (bypassStreamHasher && toHex(bypassStreamHasher.digest()) !== fileSha256) {
            throw new Error("流式重发附件内容摘要与原始描述符不一致");
          }
          streamVerifiedViaBypass = Boolean(bypassStreamHasher);
          const localChunksDone = !verifiedLocalReady;
          // 仅包裹容器打包与 HTTP /blobs 上传：网络/5xx/配额故障时复用已验证的 packedChunks 无损回退 WS 分片直投；
          // 但用户取消或中继已切换时严禁回退，必须直接中止上抛！
          try {
            const containerBytes = packEncryptedBlobContainer(packedChunks);
            checkAborted();
            const receipt = await uploadEncryptedRelayBlob(
              activeRelayClient.url,
              activeRelayToken,
              containerBytes,
              roomFetch,
              abortCtrl.signal,
            );
            checkAborted();
            blobBypassPointer = {
              blobId: receipt.blobId,
              blobSha256: receipt.sha256,
              blobSize: receipt.size,
            };
          } catch (bypassErr) {
            const errText = bypassErr instanceof Error ? bypassErr.message : String(bypassErr);
            if (isRelayBindingBroken() || abortCtrl.signal.aborted || errText.includes("已取消")) {
              throw bypassErr;
            }
            blobBypassPointer = undefined;
            bypassPackedChunks = packedChunks;
            bypassWroteLocalChunks = localChunksDone;
          }
        }

        const manifest: FileManifestPayload = {
          kind: "pigeon-file-manifest",
          v: 1,
          fileId,
          name: safeName,
          mime,
          size,
          chunkSize: FILE_CHUNK_SIZE,
          totalChunks,
          sha256: fileSha256,
          fileKeyB64: b64(fileKey),
          ...(opts.caption?.trim() ? { caption: opts.caption.trim() } : {}),
          ...(blobBypassPointer ? { blobBypass: blobBypassPointer } : {}),
        };

        const manifestBinary = await sealPayloadText(JSON.stringify(manifest), manifestMsgId, fileSentAt);
        checkAborted();
        const manifestBlocks = splitMessageForNetwork(manifestBinary, netLimits, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId: manifestMsgId,
        }).map((b) => b.text);

        // 2. 尚未预建气泡（离线导出或流式重发）时，在此写入轻量附件消息描述符
        if (!msg) {
          const encSendDescBody = await encryptMessageBody(descBody);
          checkAborted();
          const savedMsg = await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
            tauri.messageAdd(
              {
                contactId: contact ? contact.id : null,
                groupId: group ? group.id : null,
                direction: "out",
                body: encSendDescBody,
                msgId: manifestMsgId,
                blocks: viaNetwork ? [] : manifestBlocks,
                signatureOk: true,
                status: "sending",
                senderFpr: myFpr,
                channel: boundOnline && boundEp ? "room" : legacyOnline ? "relay" : "offline",
                createdAt: fileSentAt,
              },
              ep,
              writeToken ?? undefined,
            ),
          );
          msg = { ...savedMsg, body: descBody };
          msgRecordId = msg.id;
          checkAborted();
          upsertMessageInState(msgKey, msg);
        }

        const abortableSleep = (ms: number): Promise<void> =>
          new Promise<void>((resolve, reject) => {
            try {
              checkAborted();
            } catch (err) {
              reject(err);
              return;
            }
            const onAbort = () => {
              clearTimeout(timer);
              reject(new Error("已取消上传"));
            };
            const timer = setTimeout(() => {
              abortCtrl.signal.removeEventListener("abort", onAbort);
              try {
                checkAborted();
                resolve();
              } catch (err) {
                reject(err);
              }
            }, ms);
            abortCtrl.signal.addEventListener("abort", onAbort, { once: true });
          });

        const sendPacketOnce = async (
          pktMsgId: string,
          pktBlocks: string[],
          onAckSync?: (st: Message["status"]) => void,
        ): Promise<Message["status"]> => {
          checkAborted();
          const useRoom = Boolean(boundOnline && boundEp);
          const useRelay = !useRoom && Boolean(legacyOnline && relayTarget);
          if (!useRoom && !useRelay) {
            return "local";
          }
          const ackPromise = new Promise<Message["status"]>((resolve, reject) => {
            const onAbort = () => {
              const w = packetAckWaitersRef.current.get(pktMsgId);
              if (w) {
                clearTimeout(w.timer);
                packetAckWaitersRef.current.delete(pktMsgId);
              }
              reject(new Error("已取消上传"));
            };
            if (
              abortCtrl.signal.aborted ||
              sessionEpochRef.current !== startEpoch ||
              activeWriteTokenRef.current !== writeToken
            ) {
              reject(new Error("已取消上传"));
              return;
            }
            const timer = setTimeout(() => {
              packetAckWaitersRef.current.delete(pktMsgId);
              abortCtrl.signal.removeEventListener("abort", onAbort);
              reject(new Error("等待服务端确认超时，请检查网络后重试"));
            }, 30_000);
            abortCtrl.signal.addEventListener("abort", onAbort, { once: true });
            packetAckWaitersRef.current.set(pktMsgId, {
              resolve: (st) => {
                abortCtrl.signal.removeEventListener("abort", onAbort);
                onAckSync?.(st);
                resolve(st);
              },
              reject: (err) => {
                abortCtrl.signal.removeEventListener("abort", onAbort);
                reject(err);
              },
              timer,
            });
          });
          ackPromise.catch(() => {});

          if (useRoom && boundEp) {
            const ok = endpointManagerRef.current?.send(boundEp.id, pktMsgId, pktBlocks) ?? false;
            if (!ok) {
              settlePendingAck(pktMsgId, "failed");
              throw new Error("房间连接已断开，文件上传中断");
            }
            return await ackPromise;
          }
          assertBoundRelayUnchanged();
          const sendClient = boundRelayClient as RelayClient | null;
          const ok = sendClient?.send(relayTarget!, pktMsgId, pktBlocks) ?? false;
          if (!ok) {
            settlePendingAck(pktMsgId, "failed");
            throw new Error("中继连接已断开，文件上传中断");
          }
          return await ackPromise;
        };

        const RATE_LIMIT_BACKOFF_MS = [350, 700, 1200, 2000, 2500, 3000];
        const MAX_RATE_LIMIT_RETRIES = 10;
        const QUEUE_FULL_BACKOFF_MS = [400, 800, 1200, 1800, 2500, 3000];
        const QUEUE_FULL_WAIT_BUDGET_MS = 45_000;

        const assertTransportStillOnline = () => {
          if (boundOnline && boundEp) {
            const rt = roomRuntimesRef.current[boundEp.id];
            if (!rt || rt.status !== "online") {
              throw new Error("房间连接已断开，文件上传中断");
            }
          } else if (legacyOnline && relayTarget) {
            assertBoundRelayUnchanged();
            const sendClient = boundRelayClient as RelayClient | null;
            if (sendClient?.status !== "online") {
              throw new Error("中继连接已断开，文件上传中断");
            }
          }
        };

        const sendPacket = async (
          pktMsgId: string,
          pktBlocks: string[],
          onAckSync?: (st: Message["status"]) => void,
        ): Promise<Message["status"]> => {
          let rateRetries = 0;
          let queueRetries = 0;
          let queueWaitedMs = 0;

          // I-6: 仅在发送后续分片之前限速等待；首包及末包收到服务端 ACK 后立即返回，绝不在末包 ACK 后空等 55ms 暴露断线竞态
          if (sentPacketCount > 0) {
            if (boundOnline && boundEp) {
              await abortableSleep(25);
            } else if (legacyOnline && relayTarget) {
              await abortableSleep(55);
            }
          }

          while (true) {
            checkAborted();
            try {
              return await sendPacketOnce(pktMsgId, pktBlocks, onAckSync);
            } catch (err) {
              checkAborted();
              if (!(err instanceof PacketSendError) || !err.retryable) {
                throw err;
              }
              assertTransportStillOnline();
              if (err.code === "rate_limited") {
                if (rateRetries >= MAX_RATE_LIMIT_RETRIES) {
                  throw new Error("发送频率受限，多次退避重试后仍被拒绝，请稍后重试");
                }
                const delay = RATE_LIMIT_BACKOFF_MS[Math.min(rateRetries, RATE_LIMIT_BACKOFF_MS.length - 1)];
                rateRetries += 1;
                await abortableSleep(delay);
                assertTransportStillOnline();
                continue;
              }
              if (err.code === "queue_full") {
                const delay = QUEUE_FULL_BACKOFF_MS[Math.min(queueRetries, QUEUE_FULL_BACKOFF_MS.length - 1)];
                if (queueWaitedMs + delay > QUEUE_FULL_WAIT_BUDGET_MS) {
                  throw new Error(
                    "对方离线队列已满，暂无法继续接收更多分片；请待对方上线同步后再点击重试，或改用离线加密文件传输",
                  );
                }
                queueRetries += 1;
                queueWaitedMs += delay;
                await abortableSleep(delay);
                assertTransportStillOnline();
                continue;
              }
              throw err;
            }
          }
        };

        if (viaNetwork) {
          // M-1a & I-6 & Round-6/8 Minor 4 + Important: 从发送 manifest 起即登记有界附件投递跟踪器（sending: true, finalizing: true）；
          // 满额淘汰时严格保护在途、待落定父状态（finalizing/未落盘基础路由/延迟队列中）及待提交 sent 条目
          if (pendingAttachmentDeliveryRef.current.size >= MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES) {
            let evictSid: string | undefined;
            let evictCreatedAt = Infinity;
            for (const [candSid, candRec] of pendingAttachmentDeliveryRef.current.entries()) {
              if (
                !candRec.sending &&
                !candRec.finalizing &&
                !candRec.completedAwaitingSentCommit &&
                candRec.baseTrackerPersisted &&
                !pendingAttachmentDeferredQueuedRef.current.has(candSid) &&
                candRec.createdAt < evictCreatedAt
              ) {
                evictSid = candSid;
                evictCreatedAt = candRec.createdAt;
              }
            }
            if (evictSid !== undefined) clearPendingAttachmentDelivery(evictSid);
          }
          clearPendingAttachmentDelivery(storageId);
          pendingAttachmentDeliveryRef.current.set(storageId, {
            targetKey: msgKey,
            msgRecordId: msg!.id,
            manifestMsgId,
            relayUrl: boundRelayUrl,
            deliveryMode: blobBypassPointer ? "blob" : "chunked",
            multiPacket: !blobBypassPointer,
            sending: true,
            finalizing: true,
            receiptVersion: 0,
            persistedReceiptVersion: 0,
            baseTrackerPersisted: false,
            trackedPacketMsgIds: new Set([manifestMsgId]),
            remainingQueuedMsgIds: new Set(),
            deliveredMsgIds: new Set(),
            createdAt: Date.now(),
          });
          attachmentPacketToParentRef.current.set(manifestMsgId, storageId);
          const st = await sendPacket(manifestMsgId, manifestBlocks, (ackSt) => {
            if (ackSt === "queued" && !queuedPacketMsgIds.includes(manifestMsgId)) {
              queuedPacketMsgIds.push(manifestMsgId);
            }
            // I-6: PGB1 单清单旁路在 onSentAck 回调内同步解除传输层断线绑定（零微任务时间窗），杜绝立刻断线误标 failed
            if (blobBypassPointer) {
              markAllPacketsAckedNow();
            }
          });
          if (st === "queued" && !queuedPacketMsgIds.includes(manifestMsgId)) {
            queuedPacketMsgIds.push(manifestMsgId);
          }
          overallStatus = worstDeliveryStatus(overallStatus, st);
          sentPacketCount += 1;
          if (blobBypassPointer) {
            markAllPacketsAckedNow();
          }
        }

        const collectOfflineBlob = !viaNetwork && opts.autoDownloadOffline === false;
        const offlineParts: string[] = [];
        let offlineBuffered = 0;
        let exportedBytes = 0;
        const exportEncoder = new TextEncoder();
        const pushOfflinePart = (text: string) => {
          offlineBuffered += text.length;
          if (offlineBuffered > MAX_MEMORY_FALLBACK_EXPORT_BYTES) {
            throw new Error("离线加密内容超出内存安全上限");
          }
          offlineParts.push(text);
        };
        if (exportWriter) {
          const headerText = formatOfflineStreamHeader(manifestBlocks);
          exportedBytes += exportEncoder.encode(headerText).byteLength;
          await exportWriter.writeText(headerText);
        } else if (collectOfflineBlob) {
          pushOfflinePart(formatOfflineStreamHeader(manifestBlocks));
        }

        // 3. 若未走大对象旁路，则逐片 192 KiB 流式读取 → PGA2 静态加密落盘（如未预落盘）→ AEAD 加密 → 推送网络或流式写入离线密文（P0-09, NEW-P1-05）
        const streamHasher = isStreamInput && !streamVerifiedViaBypass ? nobleSha256.create() : null;
        if (!blobBypassPointer) {
          for (let idx = 0; idx < totalChunks; idx++) {
            checkAborted();
            let enc: { nonceB64: string; ctB64: string };
            if (bypassPackedChunks && idx < bypassPackedChunks.length) {
              // 旁路上传失败回退：直接复用首轮已加密分片（与本地已落盘 PGA2），绝不重复消费一次性重发流
              const reused = bypassPackedChunks[idx];
              enc = { nonceB64: b64(reused.nonce), ctB64: b64(reused.ciphertext) };
            } else {
              const slice = isStreamInput
                ? await file.streamReadChunk(idx)
                : await readSliceBytes(source!, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
              checkAborted();
              if (streamHasher) streamHasher.update(slice);
              if (!verifiedLocalReady && !bypassWroteLocalChunks) {
                const localEncSlice = await pqSession.encryptLocalAttachmentChunkWithSession(
                  null,
                  storageId,
                  idx,
                  slice,
                  totalChunks,
                );
                checkAborted();
                // NEW9-P1-01 & I-4: 离线与流式外发分片暂存同样强制绑定持久代次与活跃写会话令牌（同会话合法轮换/清理自动跟随最新 epoch）
                await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
                  tauri.attachmentPutChunk(
                    storageId,
                    idx,
                    bytesToBase64(localEncSlice),
                    ep,
                    writeToken ?? undefined,
                  ),
                );
                checkAborted();
              }

              enc = encryptFileChunk({
                fileKey,
                fileId,
                idx,
                totalChunks,
                fileSha256,
                plaintext: slice,
              });
            }

            if (viaNetwork) {
              const chunkPayload: FileChunkPayload = {
                kind: "pigeon-file-chunk",
                v: 1,
                fileId,
                idx,
                totalChunks,
                nonceB64: enc.nonceB64,
                ctB64: enc.ctB64,
              };
              const chunkMsgId = randomMsgId();
              const activeTrack = pendingAttachmentDeliveryRef.current.get(storageId);
              if (activeTrack) {
                activeTrack.trackedPacketMsgIds.add(chunkMsgId);
                attachmentPacketToParentRef.current.set(chunkMsgId, storageId);
              }
              const chunkBinary = await sealPayloadText(JSON.stringify(chunkPayload), chunkMsgId);
              checkAborted();
              const chunkBlocks = splitMessageForNetwork(chunkBinary, netLimits, {
                preferredChunkSize: NET_FILE_BLOCK_SIZE,
                msgId: chunkMsgId,
              }).map((b) => b.text);
              const st = await sendPacket(chunkMsgId, chunkBlocks, (ackSt) => {
                if (ackSt === "queued" && !queuedPacketMsgIds.includes(chunkMsgId)) {
                  queuedPacketMsgIds.push(chunkMsgId);
                }
                // I-6: 末片在 onSentAck 回调内同步解除传输层断线绑定（零微任务时间窗），杜绝立刻断线误标 partial
                if (idx === totalChunks - 1) {
                  markAllPacketsAckedNow();
                }
              });
              if (st === "queued" && !queuedPacketMsgIds.includes(chunkMsgId)) {
                queuedPacketMsgIds.push(chunkMsgId);
              }
              overallStatus = worstDeliveryStatus(overallStatus, st);
              sentPacketCount += 1;
              if (idx === totalChunks - 1) {
                markAllPacketsAckedNow();
              }
            } else {
              const line = formatOfflineStreamChunk({ idx, nonceB64: enc.nonceB64, ctB64: enc.ctB64 });
              if (exportWriter) {
                exportedBytes += exportEncoder.encode(line).byteLength;
                await exportWriter.writeText(line);
              } else if (collectOfflineBlob) {
                pushOfflinePart(line);
              }
            }

            updateFileTransfer(storageId, { completedChunks: idx + 1, stage: "transferring", status: "sending" });
          }
        } else {
          updateFileTransfer(storageId, { completedChunks: totalChunks, stage: "transferring", status: "sending" });
        }

        const isFinalizeSessionAlive = () =>
          sessionEpochRef.current === startEpoch &&
          activeWriteTokenRef.current === writeToken &&
          unlockedRef.current;

        // P1-10 & P1-12 & I-4 & Round-5 Important 1:
        // 发端先复核已组装本地加密副本的大小与 SHA-256；若流式重发在末包已获网络 ACK 后本机新副本组装/复核失败（含流摘要不一致），
        // 清理损坏的新槽位并置 localCopyReady=false（阻止调用方删除唯一旧副本），但仍继续完成网络投递状态落定（绝不卡在 sending）
        let postAckLocalVerifyFailed = false;
        if (!verifiedLocalReady) {
          try {
            if (streamHasher && toHex(streamHasher.digest()) !== fileSha256) {
              throw new Error("流式重发附件内容摘要与原始描述符不一致");
            }
            checkAborted();
            updateFileTransfer(storageId, { stage: "verifying", status: "sending" });
            await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
              tauri.attachmentAssemble(storageId, totalChunks, ep, writeToken ?? undefined),
            );
            checkAborted();
            const verifiedLocal = await verifyAssembledFileIntegrity(storageId, size, fileSha256, totalChunks);
            checkAborted();
            if (!verifiedLocal) {
              throw new Error("本地附件副本写入后完整性复核失败");
            }
            await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
              tauri.attachmentMarkVerified(
                storageId,
                {
                  format: "pga2",
                  plainSize: size,
                  sha256: fileSha256,
                  totalChunks,
                },
                ep,
                writeToken ?? undefined,
              ),
            );
            // Round-6 Minor 5: 最后一个终验异步边界返回后先复核原会话存活，锁屏后绝不置 verifiedLocalReady=true 或触碰追踪表
            if (!isFinalizeSessionAlive()) {
              return { fileId, storageId, localCopyReady: false };
            }
            verifiedLocalReady = true;
            if (!allPacketsAcked) {
              checkAborted();
            }
          } catch (localVerifyErr) {
            if (!allPacketsAcked || !viaNetwork) {
              throw localVerifyErr;
            }
            postAckLocalVerifyFailed = true;
            if (!isFinalizeSessionAlive()) {
              return { fileId, storageId, localCopyReady: false };
            }
            const curEp = resolveSameSessionWsEpoch(startEpoch, writeToken, wsEpoch) || undefined;
            await tauri.attachmentDelete(storageId, curEp, writeToken ?? undefined).catch(() => {});
            if (!isFinalizeSessionAlive()) {
              return { fileId, storageId, localCopyReady: false };
            }
            // Round-11/12 Minor: 若联系人或父消息已删除/命中墓碑，移除残留传输卡片且不再误报「已保留原消息与原副本」提示
            const parentAliveForNotice =
              (messagesRef.current[msgKey] ?? []).some((x) => x.id === msg!.id) &&
              !tombstonedStorageIdsRef.current.has(storageId);
            if (parentAliveForNotice) {
              const localErrMsg =
                localVerifyErr instanceof Error ? localVerifyErr.message : "本机新副本复核失败";
              updateFileTransfer(storageId, {
                completedChunks: totalChunks,
                stage: "error",
                status: "error",
                error: `文件已发送至中继，但本机新副本复核失败（已保留原副本）：${localErrMsg}`,
              });
              toast("文件已发送至中继，但本机新副本保存复核失败，已保留原消息与原副本", "info");
            } else {
              setFileTransfers((prev) => {
                if (!(storageId in prev)) return prev;
                const next = { ...prev };
                delete next[storageId];
                return next;
              });
            }
          }
        }

        if (viaNetwork) {
          if (!isFinalizeSessionAlive()) {
            return { fileId, storageId, localCopyReady: false };
          }
          // Round-10 Important 1 & Round-12 Minor 2: 进入落定阶段前先检查父消息仍存活且未命中删除墓碑；
          // 若流式终验期间联系人/群聊已被删除，立即清理自身残余追踪器与传输卡片并早退，严禁进入首次登记淘汰其他有效路由！
          const curLiveMsgAtEntry = (messagesRef.current[msgKey] ?? []).find((x) => x.id === msg!.id);
          if (!curLiveMsgAtEntry || tombstonedStorageIdsRef.current.has(storageId)) {
            setFileTransfers((prev) => {
              if (!(storageId in prev)) return prev;
              const next = { ...prev };
              delete next[storageId];
              return next;
            });
            const liveOrphan = pendingAttachmentDeliveryRef.current.get(storageId);
            if (liveOrphan && liveOrphan.msgRecordId === msg!.id) {
              await clearPendingAttachmentDelivery(storageId, {
                persist: true,
                startEpoch,
                wsEpoch,
                writeToken,
              });
            }
            return { fileId, storageId, localCopyReady: false };
          }
          // I-6: 最后一包已获服务端 ACK——确保传输层断线/换线中止绑定已解除
          markAllPacketsAckedNow();
          if (!postAckLocalVerifyFailed) {
            updateFileTransfer(storageId, { completedChunks: totalChunks, stage: "ready", status: "ready", error: null });
          }
          // M-1 & M-1a & Round-5/6 Important 2 + Minor 4:
          // 仅凭显式已达 sent/read 或显式 completedAwaitingSentCommit 标志判定已收齐，绝不因追踪器缺失反推已送达
          const tracker = pendingAttachmentDeliveryRef.current.get(storageId);
          const curLiveMsg = (messagesRef.current[msgKey] ?? []).find((x) => x.id === msg!.id);
          const alreadySettledDelivered =
            curLiveMsg?.status === "read" ||
            curLiveMsg?.status === "sent" ||
            tracker?.completedAwaitingSentCommit === true;
          let finalStatus: Message["status"] = alreadySettledDelivered
            ? curLiveMsg?.status === "read"
              ? "read"
              : "sent"
            : overallStatus;
          const remainingQueued: string[] = [];
          if (!alreadySettledDelivered) {
            for (const id of queuedPacketMsgIds) {
              const deliveredViaTracker = tracker?.deliveredMsgIds.has(id) ?? false;
              const deliveredEarly = earlyDeliveredReceiptsRef.current.delete(id);
              if (!deliveredViaTracker && !deliveredEarly) {
                remainingQueued.push(id);
              }
            }
            if (finalStatus === "queued" && queuedPacketMsgIds.length > 0 && remainingQueued.length === 0) {
              finalStatus = "sent";
            }
          }
          if (finalStatus === "queued" && remainingQueued.length > 0) {
            const remainingSet = new Set(remainingQueued);
            const deliveryMode: "blob" | "chunked" = blobBypassPointer ? "blob" : "chunked";
            const isMultiPacket = deliveryMode === "chunked";
            const ensureQueuedTrackerRegistered = () => {
              if (
                remainingSet.size === 0 ||
                tombstonedStorageIdsRef.current.has(storageId) ||
                !(messagesRef.current[msgKey] ?? []).some((x) => x.id === msg!.id)
              ) {
                return;
              }
              const curTr = pendingAttachmentDeliveryRef.current.get(storageId);
              if (curTr && curTr.msgRecordId === msg!.id) {
                curTr.sending = false;
                curTr.finalizing = true;
                curTr.manifestMsgId = manifestMsgId;
                curTr.relayUrl = boundRelayUrl;
                curTr.deliveryMode = deliveryMode;
                curTr.multiPacket = isMultiPacket;
                curTr.remainingQueuedMsgIds = remainingSet;
                curTr.receiptVersion = (curTr.receiptVersion || 0) + 1;
                // 保留 manifestMsgId 与 remainingQueued 在映射中，防止晚到重复 manifest delivered 穿透常规路径提前置 sent
                for (const pid of [...curTr.trackedPacketMsgIds]) {
                  if (pid !== manifestMsgId && !remainingSet.has(pid)) {
                    curTr.trackedPacketMsgIds.delete(pid);
                    if (attachmentPacketToParentRef.current.get(pid) === storageId) {
                      attachmentPacketToParentRef.current.delete(pid);
                    }
                  }
                }
                curTr.trackedPacketMsgIds.add(manifestMsgId);
                attachmentPacketToParentRef.current.set(manifestMsgId, storageId);
                for (const pid of remainingSet) {
                  curTr.trackedPacketMsgIds.add(pid);
                  attachmentPacketToParentRef.current.set(pid, storageId);
                }
              } else {
                if (pendingAttachmentDeliveryRef.current.size >= MAX_PERSISTED_PENDING_ATTACHMENT_DELIVERIES) {
                  let evictSid: string | undefined;
                  let evictCreatedAt = Infinity;
                  for (const [candSid, candRec] of pendingAttachmentDeliveryRef.current.entries()) {
                    if (
                      !candRec.sending &&
                      !candRec.finalizing &&
                      !candRec.completedAwaitingSentCommit &&
                      candRec.baseTrackerPersisted &&
                      !pendingAttachmentDeferredQueuedRef.current.has(candSid) &&
                      candRec.createdAt < evictCreatedAt
                    ) {
                      evictSid = candSid;
                      evictCreatedAt = candRec.createdAt;
                    }
                  }
                  if (evictSid !== undefined) void clearPendingAttachmentDelivery(evictSid);
                }
                const tracked = new Set([manifestMsgId, ...remainingSet]);
                pendingAttachmentDeliveryRef.current.set(storageId, {
                  targetKey: msgKey,
                  msgRecordId: msg!.id,
                  manifestMsgId,
                  relayUrl: boundRelayUrl,
                  deliveryMode,
                  multiPacket: isMultiPacket,
                  sending: false,
                  finalizing: true,
                  receiptVersion: 1,
                  persistedReceiptVersion: 0,
                  baseTrackerPersisted: false,
                  trackedPacketMsgIds: tracked,
                  remainingQueuedMsgIds: remainingSet,
                  deliveredMsgIds: new Set(),
                  createdAt: Date.now(),
                });
                for (const pid of tracked) {
                  attachmentPacketToParentRef.current.set(pid, storageId);
                }
              }
            };
            ensureQueuedTrackerRegistered();
            // I-6 & Round-8/9 Important 1: 先有序等待包含本条及并发回执的最新快照确实提交至 SQLite，
            // 先查同一父消息存活态与终态/非空剩余集合后再决定是否重建，严禁对已完成离场的附件误重建并淘汰其他有效路由！
            let persisted = await persistPendingAttachmentDeliveries({ startEpoch, wsEpoch, writeToken });
            if (!isFinalizeSessionAlive()) {
              return { fileId, storageId, localCopyReady: false };
            }
            let liveTrackerAfterPersist = pendingAttachmentDeliveryRef.current.get(storageId);
            let latestMsgAfterPersist = (messagesRef.current[msgKey] ?? []).find((x) => x.id === msg!.id);
            const alreadySettledOrDeletedBeforeRebuild =
              !latestMsgAfterPersist ||
              latestMsgAfterPersist.status === "read" ||
              latestMsgAfterPersist.status === "sent" ||
              remainingSet.size === 0 ||
              (liveTrackerAfterPersist !== undefined &&
                liveTrackerAfterPersist.msgRecordId === msg!.id &&
                (liveTrackerAfterPersist.completedAwaitingSentCommit === true ||
                  liveTrackerAfterPersist.remainingQueuedMsgIds.size === 0));
            if (
              !alreadySettledOrDeletedBeforeRebuild &&
              (!persisted || !liveTrackerAfterPersist || liveTrackerAfterPersist.msgRecordId !== msg!.id)
            ) {
              if (!liveTrackerAfterPersist || liveTrackerAfterPersist.msgRecordId !== msg!.id) {
                ensureQueuedTrackerRegistered();
              }
              persisted = await persistPendingAttachmentDeliveries({ startEpoch, wsEpoch, writeToken });
              if (!isFinalizeSessionAlive()) {
                return { fileId, storageId, localCopyReady: false };
              }
              liveTrackerAfterPersist = pendingAttachmentDeliveryRef.current.get(storageId);
              latestMsgAfterPersist = (messagesRef.current[msgKey] ?? []).find((x) => x.id === msg!.id);
            }
            const matchingTrackerAfterPersist =
              liveTrackerAfterPersist && liveTrackerAfterPersist.msgRecordId === msg!.id
                ? liveTrackerAfterPersist
                : undefined;
            if (!latestMsgAfterPersist) {
              if (matchingTrackerAfterPersist) {
                await clearPendingAttachmentDelivery(storageId, {
                  persist: true,
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
              }
              return { fileId, storageId, localCopyReady: false };
            }
            if (
              latestMsgAfterPersist.status === "read" ||
              latestMsgAfterPersist.status === "sent" ||
              remainingSet.size === 0 ||
              (matchingTrackerAfterPersist !== undefined &&
                (matchingTrackerAfterPersist.completedAwaitingSentCommit === true ||
                  matchingTrackerAfterPersist.remainingQueuedMsgIds.size === 0))
            ) {
              finalStatus = latestMsgAfterPersist.status === "read" ? "read" : "sent";
            } else if (
              !persisted ||
              matchingTrackerAfterPersist === undefined ||
              !matchingTrackerAfterPersist.baseTrackerPersisted ||
              matchingTrackerAfterPersist.persistedReceiptVersion < matchingTrackerAfterPersist.receiptVersion
            ) {
              pendingAttachmentDeferredQueuedRef.current.set(storageId, {
                targetKey: msgKey,
                msgRecordId: msg!.id,
                startEpoch,
                wsEpoch,
                writeToken,
                desiredStatus: "queued",
                requiresTrackerPersisted: true,
              });
              toast("附件已由中继接收排队，本地回执追踪正在后台重试保存", "info");
            }
          }
          if (!pendingAttachmentDeferredQueuedRef.current.has(storageId)) {
            const statusCommitted = await commitAttachmentStatusDurable(storageId, msgKey, msg!.id, finalStatus, {
              startEpoch,
              wsEpoch,
              writeToken,
            });
            if (!isFinalizeSessionAlive()) {
              return { fileId, storageId, localCopyReady: false };
            }
            if (finalStatus !== "queued") {
              // Round-7 Important A: 仅当真实 sent 写入失败时才保留 completedAwaitingSentCommit，严禁把房间 partial/failed 误标为已完成送达！
              if (statusCommitted || finalStatus !== "sent") {
                await clearPendingAttachmentDelivery(storageId, {
                  persist: true,
                  startEpoch,
                  wsEpoch,
                  writeToken,
                });
              } else {
                const liveTr = pendingAttachmentDeliveryRef.current.get(storageId);
                if (liveTr) {
                  for (const pid of liveTr.trackedPacketMsgIds) {
                    if (attachmentPacketToParentRef.current.get(pid) === storageId) {
                      attachmentPacketToParentRef.current.delete(pid);
                    }
                  }
                  liveTr.trackedPacketMsgIds.clear();
                  liveTr.sending = false;
                  liveTr.finalizing = false;
                  liveTr.completedAwaitingSentCommit = true;
                  liveTr.remainingQueuedMsgIds.clear();
                  liveTr.receiptVersion += 1;
                  void persistPendingAttachmentDeliveries({ startEpoch, wsEpoch, writeToken });
                }
              }
              if (!isFinalizeSessionAlive()) {
                return { fileId, storageId, localCopyReady: false };
              }
            }
          }
          // 私人中继附件同步镜像（独立于 pigeon-room）：小图（≤ 2 MiB 且开启开关且本机副本已验证就绪）附带加密分片；其余仅发占位元数据
          // 逐次核验与主上传相同的原始 boundRelayClient/connGen，切线时立即跳过镜像且绝不污染主消息状态
          const isSameMirrorRelayBound = () => {
            const mirrorClient = boundRelayClient as RelayClient | null;
            return (
              !isRelayBindingBroken() &&
              mirrorClient !== null &&
              relayClientRef.current === mirrorClient &&
              mirrorClient.status === "online" &&
              relayDeviceSyncEnabledRef.current &&
              relayDeviceCountRef.current > 1
            );
          };
          if (
            legacyOnline &&
            !boundOnline &&
            isSameMirrorRelayBound() &&
            deviceIdRef.current
          ) {
            // Round-6 Minor 3: 流式来源若新副本终验失败（verifiedLocalReady=false），严禁声明 hasInlineImageSync=true 以防兄弟设备卡死在 sync-receiving
            const canSyncInlineImg =
              verifiedLocalReady &&
              settingsRef.current.syncSmallImages !== false &&
              isImageMime(mime, safeName) &&
              size <= MAX_INLINE_SYNC_IMAGE_BYTES &&
              totalChunks <= MAX_SYNC_IMG_CHUNKS;
            const syncKey = canSyncInlineImg ? generateFileKey() : null;
            const syncMeta: SyncOutAttachmentPayload = {
              v: 1,
              kind: "pigeon-sync-out-attachment",
              originDeviceId: deviceIdRef.current,
              targetType: group ? "group" : "dm",
              ...(group ? { groupId: group.id } : { peerFpr: normalizeFpr(contact!.fingerprint) }),
              msgId: manifestMsgId,
              attachment: {
                fileId,
                name: safeName,
                mime,
                size,
                sha256: fileSha256,
                totalChunks,
                ...(opts.caption?.trim() ? { caption: opts.caption.trim() } : {}),
              },
              createdAt: msg.createdAt,
              hasInlineImageSync: Boolean(syncKey),
              ...(syncKey ? { fileKeyB64: b64(syncKey) } : {}),
            };
            try {
              if (isSameMirrorRelayBound()) {
                await emitSelfSyncPayload(syncMeta);
              }
              if (syncKey && isSameMirrorRelayBound()) {
                // 若来源为一次性流式重发输入（已消费完毕），从已验证落盘的本地 PGA2 副本读取 ≤ 2 MiB 明文片，避免再调已耗尽的 streamReadChunk 发出 0 字节分片
                let localSyncPlainChunks: Uint8Array[] | null = null;
                if (isStreamInput) {
                  const collected: Uint8Array[] = [];
                  let leftoverBuf = new Uint8Array(0);
                  await streamDecryptLocalAttachment(
                    storageId,
                    null,
                    async (offset, length) => {
                      const res = await tauri.attachmentReadChunk(storageId, offset, length);
                      return {
                        bytes: res.dataB64 ? unb64(res.dataB64) : new Uint8Array(0),
                        totalSize: res.totalSize,
                        eof: res.eof,
                      };
                    },
                    async (plain) => {
                      const combined = new Uint8Array(leftoverBuf.byteLength + plain.byteLength);
                      combined.set(leftoverBuf, 0);
                      combined.set(plain, leftoverBuf.byteLength);
                      let off = 0;
                      while (combined.byteLength - off >= FILE_CHUNK_SIZE) {
                        collected.push(combined.slice(off, off + FILE_CHUNK_SIZE));
                        off += FILE_CHUNK_SIZE;
                      }
                      leftoverBuf = combined.slice(off);
                    },
                    {
                      requireEncrypted: true,
                      expectedPlainSize: size,
                      expectedSha256: fileSha256,
                      signal: abortCtrl.signal,
                      decryptFrame: (s, i, frameBytes, dOpts) =>
                        pqSession.decryptLocalAttachmentChunkWithSession(null, s, i, frameBytes, dOpts),
                    },
                  );
                  if (leftoverBuf.byteLength > 0 || collected.length === 0) {
                    collected.push(leftoverBuf);
                  }
                  localSyncPlainChunks = collected;
                }
                for (let idx = 0; idx < totalChunks; idx += 1) {
                  if (
                    abortCtrl.signal.aborted ||
                    sessionEpochRef.current !== startEpoch ||
                    activeWriteTokenRef.current !== writeToken ||
                    !isSameMirrorRelayBound() ||
                    tombstonedStorageIdsRef.current.has(storageId)
                  ) {
                    break;
                  }
                  const plainSlice = localSyncPlainChunks
                    ? (localSyncPlainChunks[idx] ?? new Uint8Array(0))
                    : await readSliceBytes(source!, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
                  if (!isSameMirrorRelayBound()) break;
                  const encSlice = encryptFileChunk({
                    fileKey: syncKey,
                    fileId,
                    idx,
                    totalChunks,
                    fileSha256,
                    plaintext: plainSlice,
                  });
                  if (!isSameMirrorRelayBound()) break;
                  await emitSelfSyncPayload({
                    v: 1,
                    kind: "pigeon-sync-img-chunk",
                    originDeviceId: deviceIdRef.current,
                    fileId,
                    storageKey: storageId,
                    idx,
                    totalChunks,
                    fileSha256,
                    nonceB64: encSlice.nonceB64,
                    ctB64: encSlice.ctB64,
                  });
                  if (idx < totalChunks - 1) {
                    await new Promise((r) => setTimeout(r, 55));
                  }
                }
              }
            } catch {
              // CLIENT-4: 兄弟设备镜像同步失败不得污染或降级已成功送达的主消息状态
            } finally {
              if (syncKey) zeroizeBytes(syncKey);
            }
          }
          return { fileId, storageId, localCopyReady: verifiedLocalReady };
        }

        // P1-13 & P1-30 & NEW4-P2-01: 离线导出传入精确独立字节数完成校验落盘；deliveryKind 已随初始消息原子持久化，无二次写体失步风险
        let exportedPath: string | null = null;
        let deliveryKind: "native" | "fsa" | "blob-download" | undefined;
        if (exportWriter) {
          deliveryKind = exportWriter.deliveryKind;
          exportedPath = await exportWriter.finish(exportedBytes);
          exportWriter = null;
          checkAborted();
          toast(
            deliveryKind === "blob-download"
              ? `已触发浏览器下载加密文件「${offlineFileName}」，请确认浏览器已保存完成`
              : `已生成并导出加密文件「${offlineFileName}」，发送给对方即可离线解密`,
            "info",
          );
        }
        updateFileTransfer(storageId, { completedChunks: totalChunks, stage: "ready", status: "ready", error: null });
        setMessageStatusLocal(msgKey, msg!.id, "local");
        const offlineBlob = collectOfflineBlob
          ? new Blob(offlineParts, { type: "application/x-ndjson;charset=utf-8" })
          : undefined;
        return { fileId, storageId, offlineBlob, offlineFileName, exportedPath, deliveryKind };
      } catch (err) {
        if (exportWriter) {
          await exportWriter.abort().catch(() => {});
          exportWriter = null;
        }
        // I-6: 若全部子包已获服务端 ACK，落定后异常绝不清除已登记的 queued 追踪器或回退已受理消息状态，且如实回报 localCopyReady
        if (allPacketsAcked) {
          return { fileId, storageId, localCopyReady: verifiedLocalReady };
        }
        void clearPendingAttachmentDelivery(storageId);
        const isSameSendSession = () =>
          sessionEpochRef.current === startEpoch &&
          activeWriteTokenRef.current === writeToken &&
          unlockedRef.current;
        const userOrSessionCancelled =
          !isSameSendSession() || tombstonedStorageIdsRef.current.has(storageId);
        const relaySwitched = !userOrSessionCancelled && isRelayBindingBroken();
        const cancelled = userOrSessionCancelled || (!relaySwitched && abortCtrl.signal.aborted);
        const msgErr = relaySwitched
          ? "中继连接已切换或断开，文件上传已中止，请重试"
          : cancelled
            ? "已取消上传"
            : err instanceof Error
              ? err.message
              : String(err);
        if (isSameSendSession()) {
          updateFileTransfer(storageId, { stage: "error", status: cancelled ? "cancelled" : "error", error: msgErr });
          let cancelledBodyPersisted = false;
          if (msgRecordId !== null) {
            // M-1: 用户主动取消已创建气泡的外发附件时，将 cancelled: true 持久化写回描述符，且每次异步返回后都严格复核原会话与写令牌，防止跨身份误改同数字 ID 消息
            if (cancelled && attachmentDesc) {
              const cancelledBody = encodeAttachmentMessage({ ...attachmentDesc, cancelled: true });
              try {
                const encCancelled = await encryptMessageBody(cancelledBody);
                if (isSameSendSession()) {
                  await withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, (ep) =>
                    tauri.messageUpdateBody(msgRecordId!, encCancelled, ep),
                  );
                  cancelledBodyPersisted = true;
                  if (isSameSendSession()) {
                    const patchBody = (list: Message[]) =>
                      list.map((m) => (m.id === msgRecordId ? { ...m, body: cancelledBody } : m));
                    messagesRef.current = {
                      ...messagesRef.current,
                      [msgKey]: patchBody(messagesRef.current[msgKey] ?? []),
                    };
                    setMessages((prev) => ({
                      ...prev,
                      [msgKey]: patchBody(prev[msgKey] ?? []),
                    }));
                  }
                }
              } catch {
                // 写入失败时 cancelledBodyPersisted 保持 false，避免在未落盘取消标记前误删已校验副本
              }
            }
            if (isSameSendSession()) {
              setMessageStatusLocal(
                msgKey,
                msgRecordId,
                !cancelled && viaNetwork && sentPacketCount > 0 ? "partial" : "failed",
                { startEpoch, wsEpoch, writeToken },
              );
            }
          }
          // P1-11 & NEW9-P1-01 & I-2 & M-1: 若已建气泡且副本已验证但取消标记未写库成功（含离线导出取消），
          // 先保留已验证副本避免重载后出现无副本死重试；其余场景同会话立即清理，且始终复核原会话
          const keepVerifiedCopyBecauseCancelBodyUnpersisted =
            cancelled && msgRecordId !== null && verifiedLocalReady && !cancelledBodyPersisted;
          const shouldDeleteLocalCopy =
            !keepVerifiedCopyBecauseCancelBodyUnpersisted &&
            (cancelled || !viaNetwork || !verifiedLocalReady || msgRecordId === null);
          if (shouldDeleteLocalCopy && isSameSendSession()) {
            const curEp = resolveSameSessionWsEpoch(startEpoch, writeToken, wsEpoch) || undefined;
            await tauri.attachmentDelete(storageId, curEp, writeToken ?? undefined).catch(() => {});
          }
        }
        throw relaySwitched || cancelled ? new Error(msgErr) : err;
      } finally {
        endActiveFileTransfer();
        outboundRelayAbortersRef.current.delete(storageId);
        fileAbortersRef.current.delete(storageId);
        fileAbortersRef.current.delete(fileId);
      }
    },
    [
      beginActiveFileTransfer,
      clearPendingAttachmentDelivery,
      contactSecurity,
      emitSelfSyncPayload,
      endActiveFileTransfer,
      ensureFreshContactBundlesForRelaySend,
      upsertMessageInState,
      encryptMessageBody,
      endpointForContact,
      isLocalCryptoReady,
      refreshMyBundle,
      relayStatus,
      resolveSameSessionWsEpoch,
      roomFetch,
      setMessageStatusLocal,
      settlePendingAck,
      toast,
      unlocked,
      updateFileTransfer,
      verifyAssembledFileIntegrity,
      withSameSessionEpochRetry,
    ],
  );
  sendFileRef.current = sendFile;

  const importOfflineEncryptedFile = useCallback(
    async (rawOrFile: File | string, contextContactId: number | null) => {
      if (!unlocked || !isLocalCryptoReady()) throw new Error("请先解锁私钥再解密文件");
      const startEpoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const importAbort = new AbortController();
      const abortKey = `import_${randomMsgId()}`;
      fileAbortersRef.current.set(abortKey, importAbort);
      beginActiveFileTransfer();

      let targetState: IncomingFileEntry | null = null;
      let alreadyCompleted = false;
      let newlyAddedMsg: { id: number; key: string } | null = null;
      let resumingExistingIncomplete = false;
      let receivedChunkCount = 0;

      // P0-09 & P1-08 & P1-12: 恒定内存流式解析（支持取消信号）+ 核对磁盘 verified 状态允许半成品续导 + 严格拒绝缺片/重复片
      try {
        await streamParseOfflineCipherFile(
          rawOrFile,
          {
            onHeader: async (manifestBlocks) => {
              if (importAbort.signal.aborted || sessionEpochRef.current !== startEpoch) {
                throw new Error("已取消导入");
              }
              const report = await receivePasteInternal(manifestBlocks.join("\n\n"), contextContactId, {
                allowInspectDuplicateManifest: true,
              });
              if (report.errors.length > 0) {
                throw new Error(report.errors[0]);
              }
              if (report.manifestAdded) {
                const st = incomingFilesRef.current.get(report.manifestAdded.storageId) ?? null;
                if (!st) {
                  throw new Error("未能初始化离线文件的接收状态");
                }
                targetState = st;
                newlyAddedMsg = { id: st.msgId, key: st.msgKey };
                // P1-12: 将离线导入 AbortController 映射到可见 storageId/fileId，使 cancelFileTransfer 能实时中止导入
                fileAbortersRef.current.set(st.storageId, importAbort);
                fileAbortersRef.current.set(st.manifest.fileId, importAbort);
                return;
              }
              if (report.duplicateManifest) {
                // P1-08: 命中已有消息但磁盘附件未验证完成 -> 续导补齐缺片并校验，绝不误报“此前已完成”
                const st = incomingFilesRef.current.get(report.duplicateManifest.storageId) ?? null;
                if (!st) {
                  throw new Error("未能恢复未完成文件的接收状态");
                }
                targetState = st;
                resumingExistingIncomplete = true;
                fileAbortersRef.current.set(st.storageId, importAbort);
                fileAbortersRef.current.set(st.manifest.fileId, importAbort);
                return;
              }
              if (report.completedFile) {
                alreadyCompleted = true;
                return;
              }
              throw new Error("未能在加密文件中验证有效的清单签名");
            },
            onChunk: async (c) => {
              if (importAbort.signal.aborted || sessionEpochRef.current !== startEpoch) {
                throw new Error("已取消导入");
              }
              if (alreadyCompleted) return;
              if (!targetState) {
                throw new Error("离线加密文件缺少有效清单头");
              }
              receivedChunkCount += 1;
              // 续导场景允许已落盘分片幂等跳过，但首次导入严格拒绝包内重复片
              const seenInThisImport = resumingExistingIncomplete ? false : true;
              await processIncomingFileChunk(
                targetState,
                {
                  kind: "pigeon-file-chunk",
                  v: 1,
                  fileId: targetState.manifest.fileId,
                  idx: c.idx,
                  totalChunks: targetState.manifest.totalChunks,
                  nonceB64: c.nonceB64,
                  ctB64: c.ctB64,
                },
                { strictDuplicate: seenInThisImport },
              );
            },
          },
          importAbort.signal,
        );
      } catch (err) {
        const wasUserCancelled =
          importAbort.signal.aborted && sessionEpochRef.current === startEpoch && unlockedRef.current;
        const displayErr = wasUserCancelled ? "已取消导入" : err instanceof Error ? err.message : String(err);
        if (targetState) {
          const st = targetState as IncomingFileEntry;
          const sameImportSession =
            sessionEpochRef.current === startEpoch && activeWriteTokenRef.current === writeToken && unlockedRef.current;
          if (!resumingExistingIncomplete && sameImportSession) {
            if (incomingFilesRef.current.get(st.storageId) === st) {
              incomingFilesRef.current.delete(st.storageId);
            }
            await tauri.fileTransferDelete(st.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
            await tauri.attachmentDelete(st.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
            if (newlyAddedMsg) {
              const added = newlyAddedMsg as { id: number; key: string };
              await tauri.messageDelete(added.id, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
              setMessages((m) => ({
                ...m,
                [added.key]: (m[added.key] ?? []).filter((x) => x.id !== added.id),
              }));
            }
          }
          if (sameImportSession) {
            updateFileTransfer(st.storageId, {
              stage: "error",
              status: wasUserCancelled ? "cancelled" : "error",
              error: displayErr,
            });
          }
          // P1-12: 用户取消离线导入并完成回滚清理后，立即解除同槽 tombstone，支持无需锁屏直接重导同一文件
          if (wasUserCancelled) {
            tombstonedStorageIdsRef.current.delete(st.storageId);
            tombstonedStorageIdsRef.current.delete(st.manifest.fileId);
          }
        }
        throw wasUserCancelled ? new Error("已取消导入") : err;
      } finally {
        endActiveFileTransfer();
        fileAbortersRef.current.delete(abortKey);
        if (targetState) {
          const st = targetState as IncomingFileEntry;
          fileAbortersRef.current.delete(st.storageId);
          fileAbortersRef.current.delete(st.manifest.fileId);
        }
      }

      if (alreadyCompleted) {
        toast("该加密文件此前已导入完成", "info");
        return;
      }
      if (!targetState) {
        throw new Error("未能在加密文件中读取有效清单");
      }

      const st = targetState as IncomingFileEntry;
      const info = await tauri.attachmentInfo(st.storageId);
      const sameImportPost =
        sessionEpochRef.current === startEpoch && activeWriteTokenRef.current === writeToken && unlockedRef.current;
      if (receivedChunkCount < st.manifest.totalChunks || !info.exists || info.verified === false) {
        if (!resumingExistingIncomplete && sameImportPost) {
          if (incomingFilesRef.current.get(st.storageId) === st) {
            incomingFilesRef.current.delete(st.storageId);
          }
          await tauri.fileTransferDelete(st.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
          await tauri.attachmentDelete(st.storageId, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
          if (newlyAddedMsg) {
            const added = newlyAddedMsg as { id: number; key: string };
            await tauri.messageDelete(added.id, wsEpoch || undefined, writeToken ?? undefined).catch(() => {});
            setMessages((m) => ({
              ...m,
              [added.key]: (m[added.key] ?? []).filter((x) => x.id !== added.id),
            }));
          }
        }
        if (sameImportPost) {
          updateFileTransfer(st.storageId, {
            stage: "error",
            status: "error",
            error: `加密文件不完整（仅收到 ${receivedChunkCount}/${st.manifest.totalChunks} 片）`,
          });
        }
        throw new Error(`加密文件不完整（仅收到 ${receivedChunkCount} / ${st.manifest.totalChunks} 片），导入已中止`);
      }

      toast(`已解密并验证文件「${st.manifest.name}」`, "success");
    },
    [beginActiveFileTransfer, endActiveFileTransfer, processIncomingFileChunk, receivePasteInternal, toast, unlocked, updateFileTransfer],
  );

  const saveAttachmentFile = useCallback(
    async (storageId: string, name: string, mime: string, expect?: AttachmentVerifyExpectation) => {
      const res = await saveBinaryAttachment(
        storageId,
        name,
        mime,
        {
          decryptChunk: (sid, idx, frameBytes, opts) =>
            pqSession.decryptLocalAttachmentChunkWithSession(null, sid, idx, frameBytes, opts),
        },
        expect,
      );
      if (!res) return null;
      return res.path;
    },
    [],
  );

  const loadAttachmentPreviewUrl = useCallback(
    async (storageId: string, mime: string, expect?: AttachmentVerifyExpectation) => {
      return loadAttachmentBlobUrl(
        storageId,
        mime,
        undefined,
        {
          decryptChunk: (sid, idx, frameBytes, opts) =>
            pqSession.decryptLocalAttachmentChunkWithSession(null, sid, idx, frameBytes, opts),
        },
        expect,
      );
    },
    [],
  );

  // ---------- 设置与彻底清空（P0-06/P0-07/P0-08） ----------

  const setSetting = useCallback(async (key: keyof AppSettings, value: number | string | boolean) => {
    const epoch = sessionEpochRef.current;
    let normalizedValue = value;
    if (key === "autoRotatePrekeyDays") {
      normalizedValue = Math.min(30, Math.max(0, Math.floor(Number(value) || 0)));
    } else if (key === "prekeyGraceDays") {
      normalizedValue = Math.min(30, Math.max(1, Math.floor(Number(value) || 14)));
    }
    if (
      key === "autoCheckUpdates" ||
      key === "ignoredUpdateVersion" ||
      key === "readReceipts" ||
      key === "desktopNotifications" ||
      key === "updateDownloadMode" ||
      key === "compressImages" ||
      key === "useRelayBlobBypass" ||
      key === "autoRotatePrekeyDays" ||
      key === "prekeyGraceDays" ||
      key === "padSealedMessages"
    ) {
      if (!unlockedRef.current) return;
      if (key === "autoRotatePrekeyDays" || key === "prekeyGraceDays") {
        prekeyPolicyVersionRef.current += 1;
      }
      await tauri.settingsSet(key, String(normalizedValue), workspaceEpochRef.current, activeWriteTokenRef.current ?? undefined);
      if (!unlockedRef.current || sessionEpochRef.current !== epoch) return;
    } else {
      await tauri.settingsSet(key, String(normalizedValue));
    }
    setSettingsState((s) => ({ ...s, [key]: normalizedValue }) as AppSettings);
  }, []);

  const refreshRelayQueueStats = useCallback(async (): Promise<RelayQueueStats | null> => {
    const client = relayClientRef.current;
    if (!client || client.status !== "online") return null;
    const connGen = client.getConnectionGen();
    const stats = await client.requestQueueStats();
    if (stats && relayClientRef.current === client && client.getConnectionGen() === connGen) {
      setRelayQueueStats(stats);
      setRelayQueueStatsUpdatedAt(Date.now());
    }
    return stats;
  }, []);

  const savePushWebhook = useCallback(
    async (url: string | null, kind: PushWebhookKind): Promise<RelayPushWebhookResult> => {
      if (!unlockedRef.current || !identityRef.current) {
        return { ok: false, error: "私钥未解锁" };
      }
      const trimmed = typeof url === "string" ? url.trim() : "";
      let normalizedUrl = "";
      if (trimmed) {
        const checked = validatePushWebhookUrlClient(trimmed);
        if (!checked.ok) {
          return { ok: false, error: checked.error };
        }
        normalizedUrl = checked.normalizedUrl;
      }
      const epoch = sessionEpochRef.current;
      const wsEpoch = workspaceEpochRef.current;
      const writeToken = activeWriteTokenRef.current;
      const storedVal = normalizedUrl
        ? await pqSession.encryptLocalStringWithSession(
            null,
            JSON.stringify({ url: normalizedUrl, kind }),
            "push-webhook",
          )
        : "";
      if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
        return { ok: false, error: "会话已锁定，操作已取消" };
      }

      // 若中继当前在线，先经中继校验并确认成功后再落盘，绝不将服务端拒绝的非法地址污染本地存储
      const client = relayClientRef.current;
      if (client && client.status === "online") {
        const res = await client.setPushWebhook(normalizedUrl || null, kind);
        if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
          return { ok: false, error: "会话已锁定，操作已取消" };
        }
        if (!res.ok) {
          return res;
        }
        const syncedRelayUrl = normalizedUrl && res.enabled ? relayUrlRef.current : "";
        const storedOnlineVal = normalizedUrl
          ? await pqSession.encryptLocalStringWithSession(
              null,
              JSON.stringify({ url: normalizedUrl, kind, ...(syncedRelayUrl ? { syncedRelayUrl } : {}) }),
              "push-webhook",
            )
          : "";
        if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
          return { ok: false, error: "会话已锁定，操作已取消" };
        }
        await tauri.settingsSet(PUSH_WEBHOOK_SETTING, storedOnlineVal, wsEpoch || undefined, writeToken ?? undefined);
        if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
          return { ok: false, error: "会话已锁定，操作已取消" };
        }
        pushWebhookUrlRef.current = normalizedUrl;
        pushWebhookKindRef.current = kind;
        pushWebhookSyncedRelayUrlRef.current = syncedRelayUrl;
        serverPushEnabledRef.current = Boolean(res.enabled);
        setPushWebhookUrl(normalizedUrl);
        setPushWebhookKind(kind);
        setPushWakeupSupported(true);
        setPushWakeupEnabledOnServer(Boolean(res.enabled));
        return res;
      }

      await tauri.settingsSet(PUSH_WEBHOOK_SETTING, storedVal, wsEpoch || undefined, writeToken ?? undefined);
      if (!unlockedRef.current || sessionEpochRef.current !== epoch) {
        return { ok: false, error: "会话已锁定，操作已取消" };
      }
      pushWebhookUrlRef.current = normalizedUrl;
      pushWebhookKindRef.current = kind;
      pushWebhookSyncedRelayUrlRef.current = "";
      setPushWebhookUrl(normalizedUrl);
      setPushWebhookKind(kind);
      return { ok: true, enabled: Boolean(normalizedUrl), kind };
    },
    [],
  );

  // Signal 风格端到端加密已读回执发送：仅私聊、可见活跃窗口、600ms 去抖批量发送、不产生聊天记录或自同步镜像
  const sendReadReceiptBatch = useCallback(
    async (contactId: number, rawMsgIds: string[]) => {
      if (
        !unlockedRef.current ||
        settingsRef.current.readReceipts === false ||
        !identityRef.current ||
        identityRevoked(identityRef.current) ||
        currentViewRef.current?.type !== "chat" ||
        currentViewRef.current.contactId !== contactId ||
        (typeof document !== "undefined" && document.visibilityState !== "visible")
      ) {
        return;
      }
      const contact = contactsRef.current.find((c) => c.id === contactId);
      if (!contact || !contact.publicKey || !contact.fingerprint) return;
      const sec = contactSecurity(contact.id);
      if (sec.revoked) return;
      const boundEp = endpointForContact(contact.id);
      const boundOnline = boundEp ? roomRuntimesRef.current[boundEp.id]?.status === "online" : false;
      const relayOnline = !boundOnline && relayStatusRef.current === "online";
      if (!boundOnline && !relayOnline) return;

      const myFpr = normalizeFpr(identityRef.current.fingerprint);
      const peerFpr = normalizeFpr(contact.fingerprint);
      const inspection = inspectKeyMaterial(contact.publicKey);
      if (inspection.kind === "invalid" || inspection.kind === "empty") return;

      const startEpoch = sessionEpochRef.current;
      const startWsEpoch = workspaceEpochRef.current;
      const startWriteToken = activeWriteTokenRef.current;
      const sentIds: string[] = [];
      for (let i = 0; i < rawMsgIds.length; i += MAX_READ_RECEIPT_IDS) {
        const chunkIds = rawMsgIds.slice(i, i + MAX_READ_RECEIPT_IDS);
        const receiptMsgId = randomMsgId();
        const payload = encodeReadReceiptPayload(chunkIds, Date.now());
        const roomId =
          boundOnline && boundEp ? roomContextId(boundEp) : relayDmContextId(myFpr, peerFpr);
        let binary: Uint8Array;
        try {
          if (pqMetaRef.current && pqSession.isPqUnlocked() && inspection.kind === "bundle-v2") {
            const myBundle = myBundleRef.current ?? (await refreshMyBundle());
            const seal = await pqSession.sealV2WithActive(
              payload,
              myFpr,
              [{ fpr: peerFpr, bundle: inspection.bundle }],
              {
                bundle: myBundle,
                ctx: { roomId, msgId: receiptMsgId, recipients: [peerFpr] },
                nowMs: Date.now(),
                padBucket: settingsRef.current.padSealedMessages !== false,
              },
            );
            binary = sealToBytes(seal);
          } else {
            const pgpArmor = extractPgpPublicKey(contact.publicKey);
            if (!pgpArmor) return;
            const encoded = pgp.encodePgpContext({
              text: payload,
              from: myFpr,
              roomId,
              msgId: receiptMsgId,
              recipients: [peerFpr],
              ts: Date.now(),
            });
            binary = await pgp.encryptFor(encoded, pgpArmor);
          }
        } catch {
          return;
        }
        if (
          !unlockedRef.current ||
          sessionEpochRef.current !== startEpoch ||
          !settingsRef.current.readReceipts
        ) {
          return;
        }
        const netLimits =
          boundOnline && boundEp
            ? (roomRuntimesRef.current[boundEp.id]?.limits ?? boundEp.limits ?? DEFAULT_NET_LIMITS)
            : DEFAULT_RELAY_BLOCK_LIMITS;
        const blocks = splitMessageForNetwork(binary, netLimits, {
          preferredChunkSize: settingsRef.current.blockSize || DEFAULT_SETTINGS.blockSize,
          msgId: receiptMsgId,
        }).map((b) => b.text);
        let sent = false;
        if (boundOnline && boundEp && endpointManagerRef.current) {
          sent = endpointManagerRef.current.send(boundEp.id, receiptMsgId, blocks);
        } else if (relayOnline && relayClientRef.current) {
          sent = relayClientRef.current.send(peerFpr, receiptMsgId, blocks);
        }
        if (sent) {
          for (const id of chunkIds) {
            sentReadReceiptMsgIdsRef.current.add(`${contactId}:${id}`);
            sentIds.push(id);
          }
        }
      }

      if (sentIds.length > 0 && unlockedRef.current && sessionEpochRef.current === startEpoch) {
        const sentSet = new Set(sentIds);
        const list = messagesRef.current[String(contactId)] ?? [];
        let maxTs = readReceiptWatermarksRef.current[String(contactId)]?.lastReadCreatedAt ?? 0;
        let maxId = readReceiptWatermarksRef.current[String(contactId)]?.lastReadMsgId ?? 0;
        for (const m of list) {
          if (m.direction === "in" && m.msgId && sentSet.has(m.msgId)) {
            if (m.createdAt > maxTs || (m.createdAt === maxTs && m.id > maxId)) {
              maxTs = m.createdAt;
              maxId = m.id;
            }
          }
        }
        const prevWm = readReceiptWatermarksRef.current[String(contactId)];
        if (!prevWm || maxTs > prevWm.lastReadCreatedAt || (maxTs === prevWm.lastReadCreatedAt && maxId > prevWm.lastReadMsgId)) {
          const nextMap: ReceiptWatermarkMap = {
            ...readReceiptWatermarksRef.current,
            [String(contactId)]: { lastReadCreatedAt: maxTs, lastReadMsgId: maxId },
          };
          readReceiptWatermarksRef.current = nextMap;
          void persistEncryptedAuxSetting(
            READ_RECEIPT_WATERMARKS_SETTING,
            "read-receipt-watermarks",
            nextMap,
            { startEpoch, wsEpoch: startWsEpoch, writeToken: startWriteToken },
          ).catch(() => {});
        }
      }
    },
    [contactSecurity, endpointForContact, persistEncryptedAuxSetting, refreshMyBundle],
  );

  useEffect(() => {
    if (!unlocked || settings.readReceipts === false || view?.type !== "chat") return;
    const contactId = view.contactId;
    let active = true;
    const schedule = () => {
      if (!active) return;
      if (typeof document !== "undefined" && document.visibilityState !== "visible") return;
      const list = messagesRef.current[String(contactId)] ?? [];
      const wm = readReceiptWatermarksRef.current[String(contactId)];
      let queued = false;
      for (const m of list) {
        if (
          m.direction === "in" &&
          m.signatureOk &&
          m.msgId &&
          !historySyncedMsgIdsRef.current.has(m.id) &&
          !sentReadReceiptMsgIdsRef.current.has(`${contactId}:${m.msgId}`) &&
          isMessageAfterReceiptWatermark(m, wm)
        ) {
          let set = pendingReadReceiptsRef.current.get(contactId);
          if (!set) {
            set = new Set();
            pendingReadReceiptsRef.current.set(contactId, set);
          }
          set.add(m.msgId);
          queued = true;
        }
      }
      if (!queued) return;
      if (readReceiptTimerRef.current) clearTimeout(readReceiptTimerRef.current);
      readReceiptTimerRef.current = setTimeout(() => {
        readReceiptTimerRef.current = null;
        if (!active) return;
        const batch = pendingReadReceiptsRef.current.get(contactId);
        if (!batch || batch.size === 0) return;
        pendingReadReceiptsRef.current.delete(contactId);
        void sendReadReceiptBatch(contactId, [...batch]);
      }, 600);
    };
    schedule();
    const onVisibility = () => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        schedule();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    return () => {
      active = false;
      if (readReceiptTimerRef.current) {
        clearTimeout(readReceiptTimerRef.current);
        readReceiptTimerRef.current = null;
      }
      pendingReadReceiptsRef.current.delete(contactId);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
    };
  }, [unlocked, settings.readReceipts, view, messages, relayStatus, roomRuntimes, sendReadReceiptBatch]);

  // 解锁/重连私人中继（含 RelayClient 内部自动重连）后，自动恢复未完成的入站 PGB1 加密大对象旁路下载（I-2 & I-3）
  useEffect(() => {
    if (!unlocked || relayStatus !== "online") return;
    const client = relayClientRef.current;
    if (!client || client.status !== "online") return;
    const connGen = relayConnGenRef.current;
    const clientConnGen = client.getConnectionGen();
    const curNormUrl = client.url ? normalizeRelayUrl(client.url, { allowInsecure: true }) : "";
    for (const entry of incomingFilesRef.current.values()) {
      if (entry.manifest.blobBypass && !entry.completed) {
        if (entry.sourceRelayUrl && curNormUrl && entry.sourceRelayUrl !== curNormUrl) {
          continue;
        }
        const key = `${connGen}:${clientConnGen}:${entry.storageId}`;
        if (autoResumedBypassKeysRef.current.has(key)) continue;
        // I-3 & I-7: 经有界并发与内存预算调度器排队恢复，避免断线重连瞬间并发拉满内存或触发 429
        enqueueIncomingBlobBypassDownload(entry, { resumeKey: key });
      }
    }
  }, [unlocked, relayStatus, relayConnGen, enqueueIncomingBlobBypassDownload]);

  // 窗口级前向保密（Windowed Forward Secrecy）：
  // 1) 到期自动擦除宽限期已过的旧封装子私钥（不递增 gen、不影响多设备、不依赖自动轮换开关；I-4: 文件传输期间自动延后至空闲）
  useEffect(() => {
    if (!unlocked || demoMode || !identity || identityRevoked(identity)) return;
    let cancelled = false;
    const checkAndPrune = () => {
      if (cancelled || pruneRetiringInFlightRunRef.current !== null) return;
      if (!unlockedRef.current || !pqMetaRef.current || !pqSession.isPqUnlocked()) return;
      if (
        activeFileTransfersRef.current > 0 ||
        bypassDownloadsInFlightRef.current.size > 0 ||
        fileAbortersRef.current.size > 0
      ) {
        return;
      }
      const exp = pqMetaRef.current.earliestRetiringExpiryMs || 0;
      if (exp <= 0 || Date.now() <= exp) return;
      const runId = ++pruneRetiringSeqRef.current;
      pruneRetiringInFlightRunRef.current = runId;
      void pruneExpiredRetiringKeys(undefined, { auto: true })
        .catch(() => {})
        .finally(() => {
          if (pruneRetiringInFlightRunRef.current === runId) {
            pruneRetiringInFlightRunRef.current = null;
          }
        });
    };
    const initTimer = setTimeout(checkAndPrune, 500);
    const periodicTimer = setInterval(checkAndPrune, 3_600_000);
    return () => {
      cancelled = true;
      clearTimeout(initTimer);
      clearInterval(periodicTimer);
    };
  }, [unlocked, demoMode, identity, prekeyMetaVersion, fileTransferIdleSeq, pruneExpiredRetiringKeys]);

  // 2) 自动周期滚动封装预钥：严格要求已连接支持多设备感知的私人中继、权威确认单设备（device_count === 1）且无陈旧密钥束冲突，
  // 且在活跃文件传输期间自动延后至传输完成（I-4），杜绝备份导入、多设备竞态或中断大文件落盘！
  useEffect(() => {
    const intervalDays = settings.autoRotatePrekeyDays ?? 7;
    if (!unlocked || demoMode || !identity || identityRevoked(identity) || intervalDays <= 0) return;
    const intervalMs = intervalDays * 86_400_000;
    let cancelled = false;
    const checkAndRotate = () => {
      if (cancelled || autoRotateInFlightRunRef.current !== null) return;
      if (!unlockedRef.current || !pqMetaRef.current || !pqSession.isPqUnlocked()) return;
      if (
        activeFileTransfersRef.current > 0 ||
        bypassDownloadsInFlightRef.current.size > 0 ||
        fileAbortersRef.current.size > 0
      ) {
        return;
      }
      if (
        !relayUrlRef.current ||
        relayStatusRef.current !== "online" ||
        !relayDeviceSyncEnabledRef.current ||
        relayDeviceCountRef.current !== 1 ||
        relayStaleBundleInfoRef.current
      ) {
        return;
      }
      const lastTs = Math.max(
        prekeyLastRotatedAtRef.current || 0,
        pqMetaRef.current.kemCreatedAt || 0,
        pqMetaRef.current.createdAt || 0,
      );
      if (lastTs <= 0 || Date.now() - lastTs < intervalMs) return;
      const runId = ++autoRotateSeqRef.current;
      autoRotateInFlightRunRef.current = runId;
      void rotateKeys({ silent: true, auto: true })
        .catch(() => {})
        .finally(() => {
          if (autoRotateInFlightRunRef.current === runId) {
            autoRotateInFlightRunRef.current = null;
          }
        });
    };
    const initTimer = setTimeout(checkAndRotate, 1200);
    const periodicTimer = setInterval(checkAndRotate, 3_600_000);
    return () => {
      cancelled = true;
      clearTimeout(initTimer);
      clearInterval(periodicTimer);
    };
  }, [
    unlocked,
    demoMode,
    identity,
    relayStatus,
    relayDeviceSyncEnabled,
    relayDeviceCount,
    relayStaleBundleInfo,
    settings.autoRotatePrekeyDays,
    settings.prekeyGraceDays,
    prekeyLastRotatedAt,
    prekeyMetaVersion,
    fileTransferIdleSeq,
    rotateKeys,
  ]);

  const wipeData = useCallback(async () => {
    return withIdentityLock(async () => {
      lockInternal(false);
      endpointManagerRef.current = null;
      pendingAddsRef.current.clear();
      sessionTokensRef.current.clear();
      outgoingTargetMapRef.current.clear();

      let shredErr: string | null = null;
      try {
        await tauri.secureShredAll();
      } catch (e1) {
        shredErr = e1 instanceof Error ? e1.message : String(e1);
        // 仅在旧精简 mock 未实现 secure_shred_all 时回退 wipeAll
        if (/unknown|unsupported|未实现|未知/i.test(shredErr)) {
          await tauri.wipeAll();
          shredErr = null;
        }
      }
      const tokenClean = clearAllStoredTokens(activeProfileIdRef.current);
      if (shredErr || !tokenClean.ok) {
        const msg = [shredErr, tokenClean.error].filter(Boolean).join("; ");
        setInitError(`数据清空未完全通过校验（请检查磁盘权限后重试）：${msg}`);
        setInitState("error");
        toast(`清空数据时出现异常：${msg}`, "error");
        throw new Error(`数据清空未完全成功：${msg}`);
      }

      clearProfileScopedLsKeys(activeProfileIdRef.current);
      void syncActiveProfileMeta({
        label: activeProfileIdRef.current === DEFAULT_PROFILE_ID ? "默认身份" : undefined,
        fingerprintPrefix: "",
      });
      void refreshSecurityPosture();

      wipeVerifierRawRef.current = null;
      identityRef.current = null;
      workspaceEpochRef.current = "";
      setIdentity(null);
      setGateStatus({ exists: false, hasPassphrase: false, workspaceEpoch: "" });
      setWipeProtection({ hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 });
      setSettingsState(DEFAULT_SETTINGS);
      relayUrlRef.current = "";
      relaySecretRef.current = "";
      relayConnGenRef.current += 1;
      relayExplicitDiscoverableRef.current = null;
      relayVisibilityMapRef.current.clear();
      relayHiddenRef.current = false;
      setRelayUrl("");
      setRelaySecret("");
      setRelayConnGen(relayConnGenRef.current);
      setRelayHiddenState(false);
      setRelayServerHidden(null);
      setRelayDirectoryEnabled(null);
      setRelayVisibilityBusy(false);
      setRelayVisibilityMap({});
      pushWebhookUrlRef.current = "";
      pushWebhookKindRef.current = "bark";
      pushWebhookSyncedRelayUrlRef.current = "";
      serverPushEnabledRef.current = false;
      setPushWebhookUrl("");
      setPushWebhookKind("bark");
      setPushWakeupSupported(false);
      setPushWakeupEnabledOnServer(false);
      setRelayBlobBypass({ enabled: false, maxBytes: 0 });
      setRelayQueueStats(null);
      readReceiptWatermarksRef.current = {};
      sentReadReceiptMsgIdsRef.current.clear();
      pendingReadReceiptsRef.current.clear();
      if (readReceiptTimerRef.current) {
        clearTimeout(readReceiptTimerRef.current);
        readReceiptTimerRef.current = null;
      }
      setRelayError(null);
      broadcastWorkspaceEvent("wipe", "");
      toast("已彻底清空全部本地数据、密钥、附件与会话令牌", "success");
    });
  }, [broadcastWorkspaceEvent, lock, toast, withIdentityLock]);

  const myBundleHash = useMemo(() => {
    if (!unlocked || !identity || !pqMetaRef.current) return null;
    try {
      return inviteIdentityHashFromMeta({
        pgpFpr: identity.fingerprint,
        edPk: pqMetaRef.current.edPk,
        mldsaPk: pqMetaRef.current.mldsaPk,
        pqAnchor: pqMetaRef.current.pqAnchor,
      });
    } catch {
      return null;
    }
  }, [unlocked, identity, prekeyMetaVersion]);

  const value: StoreValue = {
    updates,
    ready,
    initState,
    initError,
    retryInit,
    pendingWipeUnbound,
    dismissStalePendingWipe,
    hasIdentity: gateStatus.exists,
    gateHasPassphrase: gateStatus.hasPassphrase,
    demoMode,
    identity,
    unlocked,
    contacts,
    groups,
    messages,
    partials,
    settings,
    view,
    toasts,

    relayUrl,
    relaySecret,
    relayError,
    relayStatus,
    relayServerName,
    relayConnGen,
    relayHidden,
    relayServerHidden,
    relayDirectoryEnabled,
    relayVisibilityBusy,
    onlineFprs,
    deviceId,
    deviceName,
    relayDeviceSyncEnabled,
    relayDeviceCount,
    relayDevices,
    relayStaleBundleInfo,
    unverifiedImportedGroupIds,
    pushWebhookUrl,
    pushWebhookKind,
    pushWakeupSupported,
    pushWakeupEnabledOnServer,
    savePushWebhook,
    relayBlobBypass,
    relayQueueStats,
    relayQueueStatsUpdatedAt,
    refreshRelayQueueStats,
    refreshRelayDevices,
    renameRelayDevice,
    revokeRelayDevice,
    incomingHistorySync,
    outgoingHistorySync,
    requestHistorySync,
    approveHistorySync,
    rejectHistorySync,
    cancelHistorySync,
    dismissHistorySyncModal,

    roomEndpoints,
    roomRuntimes,
    probeRelay,
    probeRoom,
    joinRoomEndpoint,
    updateRoomEndpoint,
    checkRoomApprovalStatus,
    cancelPendingRoomJoin,
    fetchPendingJoins,
    approveRoomJoin,
    rejectRoomJoin,
    kickRoomMemberAction,
    setRoomMemberRoleAction,
    removeRoomEndpoint,
    reconnectRoomEndpoint,
    endpointForContact,
    endpointsForContact,
    endpointForGroup,

    pqFpr: pqMetaRef.current ? pqMetaRef.current.pqFpr : null,
    pqAnchor: pqMetaRef.current ? pqMetaRef.current.pqAnchor : null,
    myBundleHash,
    prekeyGen: pqMetaRef.current?.gen ?? 1,
    prekeyLastRotatedAt,
    retiringPrekeyCount: pqMetaRef.current?.retiringCount ?? 0,
    myOrg: (() => {
      const o = myOrgInfo();
      return o.ok ? { org: o.org!, role: o.role! } : null;
    })(),
    rotateKeys,
    selfRevoke,
    revokeContact,
    createOrg,
    issueCertTo,
    contactSecurity,

    exportFullBackup,
    importFullBackup,

    setView,
    toast,
    refresh,
    createIdentity,
    importIdentityFlow,
    unlock,
    lock,
    changePass,
    wipeProtection,
    setWipePassphrase,
    clearWipePassphrase,
    setFailedWipeLimit,
    fileTransfers,
    sendFile,
    cancelFileTransfer,
    retryIncomingFileDownload,
    pruneExpiredRetiringKeys,
    importOfflineEncryptedFile,
    saveAttachmentFile,
    loadAttachmentPreviewUrl,
    addContactFromKey,
    addContactByFingerprint,
    addContactFromRelayDirectory,
    renameContact,
    setContactVerified,
    deleteContact,
    sendMessage,
    sendGroupMessage,
    retryMessage,
    receivePaste,
    clearPartial,
    connectRelay,
    disconnectRelay,
    getRelayHiddenForUrl,
    setRelayHidden,
    listRelayDirectory,
    isOnline,
    createGroup,
    addGroupMember,
    leaveGroup,
    setSetting,
    wipeData,
    readWatermarks,
    readWatermarksReady,
    markConversationRead,
    recordBackfilledUnread,
    isHistorySyncedMessageId,
    // H1 零泄露：解锁前仅向锁屏/引导层暴露匿名槽位编号，不暴露真实昵称或指纹片段；解锁后恢复完整档案信息
    profiles: unlocked
      ? profiles
      : profiles.map((p, idx) => ({
          ...p,
          label: `身份 ${idx + 1}`,
          fingerprintPrefix: null,
        })),
    activeProfileId,
    securityPosture,
    refreshSecurityPosture,
    switchProfile,
    createProfile,
    renameProfileLabel,
    deleteProfile,
  };

  return <StoreCtx.Provider value={value}>{children}</StoreCtx.Provider>;
}
