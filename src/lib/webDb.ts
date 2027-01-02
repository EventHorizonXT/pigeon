// Web / PWA / 鸿蒙浏览器持久化存储（基于 IndexedDB v4）
// - 独立 gate_meta 仓：锁屏前只读取是否存在与保护状态，绝不将完整私钥读入 JS 内存（P1-01）
// - onblocked 与 onversionchange 协作：旧标签页主动释放句柄，阻塞升级给出可重试提示（NEW-P1-04）
// - 严格代次与原子事务：改密、恢复、抹除、失败计数、受保护写入共用持久 workspaceEpoch（P0-02/03/05/08, NEW-P0-02）
// - 升级安全：保留 v26.12.15 缺少 verified 字段的历史完整附件，绝不误删（NEW-P0-01）
import type {
  AttachmentInfo,
  AttachmentVerifiedMeta,
  Contact,
  ContactDeleteResult,
  Group,
  Identity,
  Message,
  PartialMessage,
  PersistedFileTransfer,
  ProfileDeleteResult,
  ProfileRegistrySnapshot,
  ProfileSummary,
  ProfileSwitchResult,
  ReplacementContactInput,
  SecurityPosture,
  SettingEntry,
} from "./types";
import { pqIdentityAnchor } from "./bundle";
import { inspectKeyMaterial } from "./km";
import { assertActiveWriteSession, assertRequiredWriteSession } from "./sessionFence";
import {
  isOutgoingStatusDowngrade,
  isValidMessageStatus,
  normalizeMessageChannelStrict,
  normalizeMessageEndpointIdStrict,
  REPLACE_ROLLED_BACK_PREFIX,
  validateAllowedOldStatuses,
  validateMessageAddContract,
  validateReplacementChannelStatusPair,
} from "./messageDbContract";
import { FAILED_UNLOCK_COUNT_KEY, FAILED_WIPE_LIMIT_KEY, parseFailedWipeLimit } from "./wipeProtection";

const DB_NAME = "pigeon-secure-db-v1";
const DB_VERSION = 5;
const PROFILES_LS_KEY = "pigeon_profiles_v1";
const DEFAULT_PROFILE_ID = "default";
const DEFAULT_PROFILE_LABEL = "默认身份";
const MAX_PROFILES = 16;
const PROFILE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;

interface WebProfileRegistryFile {
  v: 1;
  activeProfileId: string;
  profiles: ProfileSummary[];
}

let inMemoryRegistry: WebProfileRegistryFile | null = null;
/** P1-01: 按当前标签页固定绑定档案 ID，绝不因其他标签页改写共享 localStorage 而静默重定向本页 IndexedDB */
let boundProfileId: string | null = null;
let webLockGen = 1;

function validateWebProfileId(id: string): string {
  if (typeof id !== "string" || !PROFILE_ID_RE.test(id)) {
    throw new Error("身份档案 ID 格式无效");
  }
  return id;
}

function sanitizeWebProfileLabel(raw: unknown, fallback: string): string {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  return trimmed ? trimmed.slice(0, 64) : fallback;
}

function sanitizeWebFingerprintPrefix(raw: string): string | null {
  const clean = raw.replace(/[^0-9a-fA-F]/g, "").slice(0, 16).toLowerCase();
  return clean || null;
}

function dbNameForProfile(profileId: string): string {
  validateWebProfileId(profileId);
  return profileId === DEFAULT_PROFILE_ID ? DB_NAME : `${DB_NAME}:${profileId}`;
}

function defaultWebRegistry(): WebProfileRegistryFile {
  const ts = Date.now();
  return {
    v: 1,
    activeProfileId: DEFAULT_PROFILE_ID,
    profiles: [
      {
        id: DEFAULT_PROFILE_ID,
        label: DEFAULT_PROFILE_LABEL,
        fingerprintPrefix: null,
        createdAt: ts,
        lastUsedAt: ts,
      },
    ],
  };
}

function loadWebProfileRegistry(): WebProfileRegistryFile {
  try {
    if (typeof localStorage !== "undefined") {
      const raw = localStorage.getItem(PROFILES_LS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<WebProfileRegistryFile>;
        if (
          parsed &&
          parsed.v === 1 &&
          typeof parsed.activeProfileId === "string" &&
          PROFILE_ID_RE.test(parsed.activeProfileId) &&
          Array.isArray(parsed.profiles) &&
          parsed.profiles.length > 0 &&
          parsed.profiles.length <= MAX_PROFILES &&
          parsed.profiles.every((p) => p && typeof p.id === "string" && PROFILE_ID_RE.test(p.id)) &&
          parsed.profiles.some((p) => p.id === parsed.activeProfileId)
        ) {
          const normalized: WebProfileRegistryFile = {
            v: 1,
            activeProfileId: parsed.activeProfileId,
            profiles: parsed.profiles.map((p) => ({
              id: p.id,
              label: sanitizeWebProfileLabel(p.label, DEFAULT_PROFILE_LABEL),
              fingerprintPrefix:
                typeof p.fingerprintPrefix === "string" ? sanitizeWebFingerprintPrefix(p.fingerprintPrefix) : null,
              createdAt: typeof p.createdAt === "number" ? p.createdAt : Date.now(),
              lastUsedAt: typeof p.lastUsedAt === "number" ? p.lastUsedAt : Date.now(),
            })),
          };
          inMemoryRegistry = normalized;
          return normalized;
        }
      }
    }
  } catch {
    // fallback to inMemoryRegistry / default
  }
  if (!inMemoryRegistry) {
    inMemoryRegistry = defaultWebRegistry();
    saveWebProfileRegistry(inMemoryRegistry);
  }
  return inMemoryRegistry;
}

function saveWebProfileRegistry(reg: WebProfileRegistryFile): void {
  inMemoryRegistry = {
    v: 1,
    activeProfileId: reg.activeProfileId,
    profiles: reg.profiles.map((p) => ({ ...p })),
  };
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(PROFILES_LS_KEY, JSON.stringify(inMemoryRegistry));
    }
  } catch {
    // 忽略无 localStorage 或受限环境
  }
}

function ensureBoundProfileId(): string {
  if (boundProfileId !== null) {
    return boundProfileId;
  }
  const initial = loadWebProfileRegistry().activeProfileId;
  boundProfileId = initial;
  return initial;
}

export function getActiveWebProfileId(): string {
  return ensureBoundProfileId();
}

async function closeActiveDb(): Promise<void> {
  const prev = dbPromise;
  dbPromise = null;
  activeDbName = null;
  if (!prev) return;
  try {
    const db = await prev;
    db.close();
  } catch {
    // 忽略已失败连接
  }
}

async function deleteIndexedDbByName(name: string): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  await new Promise<void>((resolve, reject) => {
    const req = indexedDB.deleteDatabase(name);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error ?? new Error("删除本地 IndexedDB 失败"));
    req.onblocked = () =>
      reject(new Error("该身份正在其他标签页中打开，请先关闭其他标签页后再移除"));
  });
}

const WEB_V5_DEDUP_MIGRATED_META_KEY = "web_v5_dedup_migrated_v1";
const WEB_MSG_ID_INDEX_CLEAN_KEY = "web_msg_id_index_clean_v1";
const CONTACT_ID_REMAP_META_KEY = "setting:pigeon_contact_id_remap_v1";
const CONTACTS_CONFLICTS_META_KEY = "contacts_migration_conflicts_v1";
const MESSAGES_CONFLICTS_META_KEY = "messages_migration_conflicts_v1";

const STORE_META = "meta";
const STORE_GATE = "gate_meta";
const STORE_CONTACTS = "contacts";
const STORE_GROUPS = "groups";
const STORE_MESSAGES = "messages";
const STORE_PARTIALS = "partials";
const STORE_ATTACHMENTS = "attachments";
const STORE_ATTACHMENT_CHUNKS = "attachment_chunks";
const STORE_FILE_TRANSFERS = "file_transfers";

const GATE_PRIMARY_KEY = "primary";
const WORKSPACE_EPOCH_META_KEY = "setting:workspace_epoch_v1";
const FAILED_UNLOCK_COUNT_META_KEY = `setting:${FAILED_UNLOCK_COUNT_KEY}`;
const FAILED_WIPE_LIMIT_META_KEY = `setting:${FAILED_WIPE_LIMIT_KEY}`;

const ALL_STORES = [
  STORE_META,
  STORE_GATE,
  STORE_CONTACTS,
  STORE_GROUPS,
  STORE_MESSAGES,
  STORE_PARTIALS,
  STORE_ATTACHMENTS,
  STORE_ATTACHMENT_CHUNKS,
  STORE_FILE_TRANSFERS,
];

interface WebGateMeta {
  exists: boolean;
  hasPassphrase: boolean;
  workspaceEpoch: string;
}

interface WebAttachmentMeta {
  fileId: string;
  totalChunks: number;
  chunkSizes: number[];
  /** 前缀和（长度 totalChunks + 1），用于 O(log N) 二分定位切片（P2-07） */
  chunkPrefixSums?: number[];
  size: number;
  /** undefined = v26.12.15 历史完整附件；false = 新版未完成整文件校验；true = 已校验 */
  verified?: boolean;
  format?: "pga2" | "pga1" | "plain";
  plainSize?: number;
  sha256?: string;
  createdAt: number;
}

export class DatabaseUpgradeBlockedError extends Error {
  constructor(message = "检测到其他标签页正占用旧版本地数据库，请关闭其他密鸽标签页后点击重试") {
    super(message);
    this.name = "DatabaseUpgradeBlockedError";
  }
}

export class WorkspaceEpochMismatchError extends Error {
  constructor(message = "[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止") {
    super(message);
    this.name = "WorkspaceEpochMismatchError";
  }
}

const versionChangeListeners = new Set<() => void>();

export function onWebDbVersionChange(listener: () => void): () => void {
  versionChangeListeners.add(listener);
  return () => {
    versionChangeListeners.delete(listener);
  };
}

function validateFileId(raw: unknown): string {
  const fid = String(raw ?? "");
  if (!/^[0-9a-f]{16,64}$/.test(fid)) {
    throw new Error("无效的附件 ID");
  }
  return fid;
}

function nextEpochToken(prev: string | undefined): string {
  const seq = Number((prev ?? "").split("-")[0] || "0") + 1;
  const rand = Math.floor(Math.random() * 0xffffffff).toString(16);
  return `${seq}-${Date.now().toString(16)}-${rand}`;
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToBytes(raw: string): Uint8Array {
  const clean = raw.replace(/\s+/g, "");
  if (!clean) return new Uint8Array(0);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function buildPrefixSums(sizes: number[]): number[] {
  const sums = new Array<number>(sizes.length + 1);
  sums[0] = 0;
  for (let i = 0; i < sizes.length; i++) {
    sums[i + 1] = sums[i] + (sizes[i] ?? 0);
  }
  return sums;
}

/** 二分查找包含 offset 的首个分片索引 */
function findChunkIndex(prefixSums: number[], offset: number): number {
  let lo = 0;
  let hi = prefixSums.length - 2;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (prefixSums[mid + 1] <= offset) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

let dbPromise: Promise<IDBDatabase> | null = null;
let activeDbName: string | null = null;
const OPEN_BLOCKED_TIMEOUT_MS = 4000;

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") {
    return Promise.reject(new Error("当前浏览器环境不支持 IndexedDB，无法持久化保存密钥与消息"));
  }
  const currentProfileId = ensureBoundProfileId();
  const reg = loadWebProfileRegistry();
  if (!reg.profiles.some((p) => p.id === currentProfileId)) {
    void closeActiveDb();
    return Promise.reject(
      new Error("当前标签页绑定的身份档案已在其他标签页中被移除，已中止访问以防跨身份写入"),
    );
  }
  const targetDbName = dbNameForProfile(currentProfileId);
  if (dbPromise && activeDbName !== targetDbName) {
    const stale = dbPromise;
    dbPromise = null;
    activeDbName = null;
    void stale.then((d) => d.close()).catch(() => {});
  }
  if (!dbPromise) {
    activeDbName = targetDbName;
    dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      let settled = false;
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(blockedTimer);
        if (activeDbName === targetDbName) {
          dbPromise = null;
          activeDbName = null;
        }
        reject(err);
      };
      const blockedTimer = setTimeout(() => {
        finishReject(new DatabaseUpgradeBlockedError());
      }, OPEN_BLOCKED_TIMEOUT_MS);

      const req = indexedDB.open(targetDbName, DB_VERSION);
      req.onblocked = () => {
        finishReject(new DatabaseUpgradeBlockedError());
      };
      req.onupgradeneeded = () => {
        const db = req.result;
        const tx = req.transaction;
        if (!db.objectStoreNames.contains(STORE_META)) {
          db.createObjectStore(STORE_META);
        }
        if (!db.objectStoreNames.contains(STORE_GATE)) {
          db.createObjectStore(STORE_GATE);
        }
        if (!db.objectStoreNames.contains(STORE_CONTACTS)) {
          db.createObjectStore(STORE_CONTACTS, { keyPath: "id", autoIncrement: true });
        }
        if (!db.objectStoreNames.contains(STORE_GROUPS)) {
          db.createObjectStore(STORE_GROUPS, { keyPath: "id" });
        }
        let createdMessagesStore = false;
        if (!db.objectStoreNames.contains(STORE_MESSAGES)) {
          const msgStore = db.createObjectStore(STORE_MESSAGES, { keyPath: "id", autoIncrement: true });
          msgStore.createIndex("by_contact", "contactId", { unique: false });
          msgStore.createIndex("by_group", "groupId", { unique: false });
          msgStore.createIndex("by_msg_id", "msgId", { unique: false });
          createdMessagesStore = true;
        }
        if (!db.objectStoreNames.contains(STORE_PARTIALS)) {
          db.createObjectStore(STORE_PARTIALS, { keyPath: "msgId" });
        }
        if (!db.objectStoreNames.contains(STORE_ATTACHMENTS)) {
          db.createObjectStore(STORE_ATTACHMENTS, { keyPath: "fileId" });
        }
        if (!db.objectStoreNames.contains(STORE_ATTACHMENT_CHUNKS)) {
          db.createObjectStore(STORE_ATTACHMENT_CHUNKS);
        }
        if (!db.objectStoreNames.contains(STORE_FILE_TRANSFERS)) {
          db.createObjectStore(STORE_FILE_TRANSFERS, { keyPath: "storageId" });
        }

        // 从旧版（v2/v3）迁移时同步回填 gate_meta 并补齐非空 workspaceEpoch（P0-02, P1-01）
        if (tx) {
          const metaStore = tx.objectStore(STORE_META);
          const gateStore = tx.objectStore(STORE_GATE);
          if (createdMessagesStore) {
            metaStore.put("1", WEB_MSG_ID_INDEX_CLEAN_KEY);
          }
          const idReq = metaStore.get("identity");
          idReq.onsuccess = () => {
            const existingId = idReq.result as Identity | undefined;
            const epochReq = metaStore.get(WORKSPACE_EPOCH_META_KEY);
            epochReq.onsuccess = () => {
              let epoch = typeof epochReq.result === "string" ? epochReq.result : "";
              if (existingId && !epoch) {
                epoch = nextEpochToken(undefined);
                metaStore.put(epoch, WORKSPACE_EPOCH_META_KEY);
              }
              const gate: WebGateMeta = {
                exists: !!existingId,
                hasPassphrase: !!existingId?.hasPassphrase,
                workspaceEpoch: epoch,
              };
              gateStore.put(gate, GATE_PRIMARY_KEY);
            };
          };
        }
      };
      req.onsuccess = () => {
        if (settled) {
          try {
            req.result.close();
          } catch {
            // 忽略
          }
          return;
        }
        settled = true;
        clearTimeout(blockedTimer);
        const db = req.result;
        // 旧标签页监听 versionchange（含跨标签页升级或删库），主动关闭句柄让变更立即完成（NEW-P1-04, R2-P2-04）
        db.onversionchange = () => {
          try {
            db.close();
          } catch {
            // 忽略
          }
          dbPromise = null;
          for (const listener of versionChangeListeners) {
            try {
              listener();
            } catch {
              // 忽略监听器异常
            }
          }
        };
        void ensureWebV5DeduplicationMigration(db)
          .then(() => resolve(db))
          .catch((err) => {
            dbPromise = null;
            reject(err instanceof Error ? err : new Error(String(err)));
          });
      };
      req.onerror = () => {
        finishReject(req.error ?? new Error("无法打开本地 IndexedDB 数据库"));
      };
    });
  }
  return dbPromise;
}

type WebClassifiedKey =
  | { kind: "bundle"; anchor: string; gen: number; materialKey: string }
  | { kind: "pgp-v1"; normalizedArmor: string }
  | { kind: "invalid" };

function classifyWebContactKey(raw: string | null | undefined, normFpr: string): WebClassifiedKey {
  const inspected = inspectKeyMaterial(raw);
  if (inspected.kind === "bundle-v2") {
    const b = inspected.bundle;
    const declared = normalizeContactFpr(b.pgpFpr);
    if (declared && declared !== normFpr) return { kind: "invalid" };
    const anchor = pqIdentityAnchor(b);
    const gen = typeof b.gen === "number" && Number.isSafeInteger(b.gen) && b.gen >= 1 ? b.gen : 1;
    const materialKey = `${anchor}|${gen}|${b.kemPk.trim()}|${b.xPk.trim()}|${normFpr}`;
    return { kind: "bundle", anchor, gen, materialKey };
  }
  if (inspected.kind === "pgp-v1") {
    return { kind: "pgp-v1", normalizedArmor: inspected.pgpArmor.replace(/\r\n/g, "\n").trim() };
  }
  return { kind: "invalid" };
}

function webClassifiedKeyEqual(a: WebClassifiedKey, b: WebClassifiedKey): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "bundle" && b.kind === "bundle") {
    return a.anchor === b.anchor && a.gen === b.gen && a.materialKey === b.materialKey;
  }
  if (a.kind === "pgp-v1" && b.kind === "pgp-v1") {
    return a.normalizedArmor === b.normalizedArmor;
  }
  return true;
}

function messageStatusRank(status: string | undefined): number {
  switch (status) {
    case "read":
      return 7;
    case "sent":
      return 6;
    case "queued":
      return 5;
    case "sending":
      return 4;
    case "local":
      return 3;
    case "partial":
      return 2;
    case "failed":
      return 1;
    default:
      return 0;
  }
}

/** P1-09 & R2-P1-01/02: 幂等升级修复历史 Web v4 库中按归一化指纹重复的联系人与碰撞消息 */
async function ensureWebV5DeduplicationMigration(db: IDBDatabase): Promise<void> {
  if (
    !db.objectStoreNames.contains(STORE_META) ||
    !db.objectStoreNames.contains(STORE_CONTACTS) ||
    !db.objectStoreNames.contains(STORE_MESSAGES)
  ) {
    return;
  }
  const storeNames = [STORE_META, STORE_CONTACTS, STORE_MESSAGES];
  if (db.objectStoreNames.contains(STORE_FILE_TRANSFERS)) storeNames.push(STORE_FILE_TRANSFERS);
  if (db.objectStoreNames.contains(STORE_PARTIALS)) storeNames.push(STORE_PARTIALS);

  const tx = db.transaction(storeNames, "readwrite");
  const done = new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("Web v5 联系人去重迁移事务失败"));
    tx.onabort = () => reject(tx.error ?? new Error("Web v5 联系人去重迁移事务中止"));
  });
  try {
    const metaStore = tx.objectStore(STORE_META);
    const alreadyDone = await reqPromise<string | undefined>(metaStore.get(WEB_V5_DEDUP_MIGRATED_META_KEY));
    if (alreadyDone === "1") {
      await done;
      return;
    }

    const contactStore = tx.objectStore(STORE_CONTACTS);
    const msgStore = tx.objectStore(STORE_MESSAGES);
    const transferStore = db.objectStoreNames.contains(STORE_FILE_TRANSFERS)
      ? tx.objectStore(STORE_FILE_TRANSFERS)
      : null;
    const partialStore = db.objectStoreNames.contains(STORE_PARTIALS)
      ? tx.objectStore(STORE_PARTIALS)
      : null;

    const allContacts = (await reqPromise<Contact[]>(contactStore.getAll())).sort((a, b) => a.id - b.id);
    const allMsgs = (await reqPromise<Message[]>(msgStore.getAll())).sort((a, b) => a.id - b.id);
    const allTransfers = transferStore
      ? await reqPromise<PersistedFileTransfer[]>(transferStore.getAll())
      : [];
    const allPartials = partialStore
      ? await reqPromise<PartialMessage[]>(partialStore.getAll())
      : [];

    const byFpr = new Map<string, Contact[]>();
    for (const c of allContacts) {
      const norm = normalizeContactFpr(c.fingerprint);
      if (!norm) {
        if (c.fingerprint != null) {
          await reqPromise(contactStore.put({ ...c, fingerprint: null }));
        }
        continue;
      }
      const list = byFpr.get(norm) ?? [];
      list.push(c);
      byFpr.set(norm, list);
    }

    const migratedAt = Date.now();
    const idRemap: Record<string, number> = {};
    const existingContactConflicts =
      (await reqPromise<unknown[]>(metaStore.get(CONTACTS_CONFLICTS_META_KEY))) ?? [];
    const contactConflicts: unknown[] = Array.isArray(existingContactConflicts)
      ? [...existingContactConflicts]
      : [];

    for (const [normFpr, group] of byFpr.entries()) {
      const keep = group[0];
      if (group.length === 1) {
        if (keep.fingerprint !== normFpr) {
          await reqPromise(contactStore.put({ ...keep, fingerprint: normFpr }));
        }
        continue;
      }

      const classified = group.map((c) => classifyWebContactKey(c.publicKey, normFpr));
      const bundleIndices: Array<{ idx: number; anchor: string; gen: number; materialKey: string }> = [];
      const distinctAnchors = new Set<string>();
      const pgpIndices: Array<{ idx: number; normalizedArmor: string }> = [];
      const distinctPgpArmors = new Set<string>();
      for (let i = 0; i < classified.length; i++) {
        const ck = classified[i];
        if (ck.kind === "bundle") {
          distinctAnchors.add(ck.anchor);
          bundleIndices.push({ idx: i, anchor: ck.anchor, gen: ck.gen, materialKey: ck.materialKey });
        } else if (ck.kind === "pgp-v1") {
          distinctPgpArmors.add(ck.normalizedArmor);
          pgpIndices.push({ idx: i, normalizedArmor: ck.normalizedArmor });
        }
      }

      let bestName = keep.name;
      for (const c of group) {
        if (!bestName.trim() && c.name.trim()) bestName = c.name;
      }

      let winnerIdx = 0;
      let bestPub: string | null = keep.publicKey;
      let bestVerified = false;
      let conflictReason: string | null = null;

      if (distinctAnchors.size > 1) {
        winnerIdx = 0;
        bestPub = keep.publicKey;
        bestVerified = false;
        conflictReason = "pq_anchor_conflict";
      } else if (bundleIndices.length > 0) {
        const genToMat = new Map<number, string>();
        let sameGenConflict = false;
        for (const b of bundleIndices) {
          const prev = genToMat.get(b.gen);
          if (prev !== undefined && prev !== b.materialKey) sameGenConflict = true;
          else genToMat.set(b.gen, b.materialKey);
        }
        if (sameGenConflict) {
          winnerIdx = 0;
          bestPub = keep.publicKey;
          bestVerified = false;
          conflictReason = "same_gen_bundle_conflict";
        } else {
          bundleIndices.sort((a, b) => {
            if (b.gen !== a.gen) return b.gen - a.gen;
            if (group[b.idx].verified !== group[a.idx].verified) return group[b.idx].verified ? 1 : -1;
            return group[a.idx].id - group[b.idx].id;
          });
          const w = bundleIndices[0];
          winnerIdx = w.idx;
          bestPub = group[w.idx].publicKey;
          bestVerified = group.some((c, i) => {
            const ck = classified[i];
            return c.verified && ck.kind === "bundle" && ck.materialKey === w.materialKey;
          });
        }
      } else if (pgpIndices.length > 0) {
        if (distinctPgpArmors.size > 1) {
          winnerIdx = 0;
          bestPub = keep.publicKey;
          bestVerified = false;
          conflictReason = "pgp_key_conflict";
        } else {
          const w = pgpIndices.find((p) => group[p.idx].verified) ?? pgpIndices[0];
          winnerIdx = w.idx;
          bestPub = group[w.idx].publicKey;
          bestVerified = group.some((c, i) => {
            const ck = classified[i];
            return c.verified && ck.kind === "pgp-v1" && ck.normalizedArmor === w.normalizedArmor;
          });
        }
      }

      const winnerClass = classified[winnerIdx];
      for (let i = 0; i < group.length; i++) {
        const dup = group[i];
        if (i === 0) {
          if (winnerIdx !== 0 && !webClassifiedKeyEqual(classified[0], winnerClass) && dup.publicKey?.trim()) {
            contactConflicts.push({
              origId: dup.id,
              survivingId: keep.id,
              name: dup.name,
              publicKey: dup.publicKey,
              fingerprint: dup.fingerprint,
              verified: dup.verified,
              createdAt: dup.createdAt,
              migratedAt,
              reason: conflictReason ?? "displaced_key_material",
            });
          }
          continue;
        }
        const shouldQuarantine =
          conflictReason !== null ||
          (!webClassifiedKeyEqual(classified[i], winnerClass) && Boolean(dup.publicKey?.trim()));
        if (shouldQuarantine) {
          contactConflicts.push({
            origId: dup.id,
            survivingId: keep.id,
            name: dup.name,
            publicKey: dup.publicKey,
            fingerprint: dup.fingerprint,
            verified: dup.verified,
            createdAt: dup.createdAt,
            migratedAt,
            reason: conflictReason ?? "displaced_key_material",
          });
        }
        idRemap[String(dup.id)] = keep.id;
        await reqPromise(contactStore.delete(dup.id));
      }
      await reqPromise(
        contactStore.put({
          ...keep,
          name: bestName,
          publicKey: bestPub,
          fingerprint: normFpr,
          verified: bestVerified,
        }),
      );
    }

    // R2-P1-02: 在联系人重映射修改 m.contactId 之前先快照每条消息的原始归属 origContactId
    const origContactIdByMsgId = new Map<number, number | null>();
    for (const m of allMsgs) {
      origContactIdByMsgId.set(m.id, m.contactId ?? null);
    }

    const remappedKeys = Object.keys(idRemap);
    if (remappedKeys.length > 0) {
      for (const m of allMsgs) {
        if (m.contactId != null && Object.prototype.hasOwnProperty.call(idRemap, String(m.contactId))) {
          m.contactId = idRemap[String(m.contactId)];
          await reqPromise(msgStore.put(m));
        }
      }
      if (transferStore) {
        for (const t of allTransfers) {
          if (t.contactId != null && Object.prototype.hasOwnProperty.call(idRemap, String(t.contactId))) {
            t.contactId = idRemap[String(t.contactId)];
            await reqPromise(transferStore.put(t));
          }
        }
      }
      if (partialStore) {
        for (const p of allPartials) {
          if (
            p.contextContactId != null &&
            Object.prototype.hasOwnProperty.call(idRemap, String(p.contextContactId))
          ) {
            p.contextContactId = idRemap[String(p.contextContactId)];
            await reqPromise(partialStore.put(p));
          }
        }
      }
      const prevRemapRaw = await reqPromise<string | undefined>(metaStore.get(CONTACT_ID_REMAP_META_KEY));
      const mergedRemap: Record<string, number> = {};
      if (typeof prevRemapRaw === "string" && prevRemapRaw) {
        try {
          const parsed = JSON.parse(prevRemapRaw) as Record<string, number>;
          if (parsed && typeof parsed === "object") Object.assign(mergedRemap, parsed);
        } catch {
          // 忽略损坏旧映射
        }
      }
      Object.assign(mergedRemap, idRemap);
      for (const k of Object.keys(mergedRemap)) {
        let target = mergedRemap[k];
        let hops = 0;
        while (Object.prototype.hasOwnProperty.call(mergedRemap, String(target)) && hops < 16) {
          const next = mergedRemap[String(target)];
          if (next === target) break;
          target = next;
          hops += 1;
        }
        mergedRemap[k] = target;
      }
      await reqPromise(metaStore.put(JSON.stringify(mergedRemap), CONTACT_ID_REMAP_META_KEY));
    }

    if (contactConflicts.length > 0) {
      await reqPromise(metaStore.put(contactConflicts, CONTACTS_CONFLICTS_META_KEY));
    }

    // R2-P1-02: 仅当全部持久化字段（含 status、createdAt、origContactId）完全一致时才折叠；
    // 同正文候选行优先保留更高投递进度与最新时间戳，其余所有非等价行均携带 origContactId 完整归档至 messages_migration_conflicts_v1
    const existingMsgConflicts =
      (await reqPromise<unknown[]>(metaStore.get(MESSAGES_CONFLICTS_META_KEY))) ?? [];
    const msgConflicts: unknown[] = Array.isArray(existingMsgConflicts) ? [...existingMsgConflicts] : [];
    const byTuple = new Map<string, Message[]>();
    for (const m of allMsgs) {
      const trimmed = (m.msgId ?? "").trim();
      if (!trimmed) continue;
      const gSender = m.groupId != null && m.direction === "in" ? (m.senderFpr ?? "").toLowerCase() : "";
      const key = `${m.contactId ?? -1}\0${m.groupId ?? ""}\0${m.direction}\0${trimmed}\0${gSender}`;
      const list = byTuple.get(key) ?? [];
      list.push(m);
      byTuple.set(key, list);
    }
    const deletedMsgIds = new Set<number>();
    for (const rows of byTuple.values()) {
      if (rows.length <= 1) continue;
      rows.sort((a, b) => a.id - b.id);
      const firstBody = rows[0].body;
      let survivor = rows[0];
      for (const cand of rows) {
        if (cand.body !== firstBody) continue;
        const rDiff = messageStatusRank(cand.status) - messageStatusRank(survivor.status);
        if (
          rDiff > 0 ||
          (rDiff === 0 && cand.createdAt > survivor.createdAt) ||
          (rDiff === 0 && cand.createdAt === survivor.createdAt && cand.id < survivor.id)
        ) {
          survivor = cand;
        }
      }
      const survivorBlocks = JSON.stringify(survivor.blocks ?? []);
      const survivorSender = (survivor.senderFpr ?? "").toLowerCase();
      const survivorOrigCid = origContactIdByMsgId.has(survivor.id)
        ? origContactIdByMsgId.get(survivor.id)!
        : (survivor.contactId ?? null);
      for (const dup of rows) {
        if (dup.id === survivor.id) continue;
        const dupOrigCid = origContactIdByMsgId.has(dup.id)
          ? origContactIdByMsgId.get(dup.id)!
          : (dup.contactId ?? null);
        const strictlyIdentical =
          dup.body === survivor.body &&
          JSON.stringify(dup.blocks ?? []) === survivorBlocks &&
          Boolean(dup.signatureOk) === Boolean(survivor.signatureOk) &&
          dup.status === survivor.status &&
          (dup.channel ?? null) === (survivor.channel ?? null) &&
          (dup.endpointId ?? null) === (survivor.endpointId ?? null) &&
          dup.createdAt === survivor.createdAt &&
          (dup.senderFpr ?? "").toLowerCase() === survivorSender &&
          dupOrigCid === survivorOrigCid;
        if (!strictlyIdentical) {
          msgConflicts.push({
            origId: dup.id,
            origContactId: dupOrigCid,
            ...dup,
            migratedAt,
            reason: "divergent_dedup_tuple",
          });
        }
        await reqPromise(msgStore.delete(dup.id));
        deletedMsgIds.add(dup.id);
      }
    }
    if (msgConflicts.length > 0) {
      await reqPromise(metaStore.put(msgConflicts, MESSAGES_CONFLICTS_META_KEY));
    }

    const hasUntrimmedSurvivor = allMsgs.some((m) => !deletedMsgIds.has(m.id) && !isMsgIdIndexClean(m));
    await reqPromise(metaStore.put(hasUntrimmedSurvivor ? "0" : "1", WEB_MSG_ID_INDEX_CLEAN_KEY));
    await reqPromise(metaStore.put("1", WEB_V5_DEDUP_MIGRATED_META_KEY));
  } catch (err) {
    try {
      tx.abort();
    } catch {
      // 忽略
    }
    await done.catch(() => {});
    throw err;
  }
  await done;
}

/** 关闭并重置连接句柄（测试与版本切换使用） */
export async function resetWebDbConnection(): Promise<void> {
  if (dbPromise) {
    try {
      const db = await dbPromise;
      db.close();
    } catch {
      // 忽略
    }
    dbPromise = null;
  }
  activeDbName = null;
  boundProfileId = null;
  inMemoryRegistry = null;
}

function reqPromise<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB 请求失败"));
  });
}

async function deleteChunksByPrefix(chunkStore: IDBObjectStore, fid: string): Promise<void> {
  if (typeof IDBKeyRange !== "undefined" && typeof IDBKeyRange.bound === "function") {
    await reqPromise(chunkStore.delete(IDBKeyRange.bound(`${fid}:`, `${fid};`, false, true)));
    return;
  }
  const keys = await reqPromise<IDBValidKey[]>(chunkStore.getAllKeys());
  const prefix = `${fid}:`;
  for (const k of keys) {
    if (typeof k === "string" && k.startsWith(prefix)) {
      await reqPromise(chunkStore.delete(k));
    }
  }
}

async function runTx<T>(
  stores: string[],
  mode: IDBTransactionMode,
  fn: (tx: IDBTransaction) => Promise<T>,
): Promise<T> {
  const db = await openDb();
  const tx = db.transaction(stores, mode);
  const done = new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("本地存储事务写入失败（可能空间不足或处于无痕受限模式）"));
    tx.onabort = () => reject(tx.error ?? new Error("本地存储事务被中止"));
  });
  let result: T;
  try {
    result = await fn(tx);
  } catch (err) {
    try {
      tx.abort();
    } catch {
      // 忽略
    }
    await done.catch(() => {});
    throw err;
  }
  await done;
  return result;
}

async function assertExpectedEpoch(metaStore: IDBObjectStore, expectedEpoch: string | undefined): Promise<string> {
  const curEpoch = (await reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY))) ?? "";
  if (expectedEpoch !== undefined && expectedEpoch !== "" && curEpoch !== expectedEpoch) {
    throw new WorkspaceEpochMismatchError();
  }
  return curEpoch;
}

/** P1-07: 每次异步查询结束后、实际执行 IndexedDB 写入前同步复核写会话令牌；失效则立即中止事务并拒写 */
function assertSessionOrAbort(tx: IDBTransaction, expectedSessionToken: number | undefined): void {
  try {
    assertActiveWriteSession(expectedSessionToken);
  } catch (err) {
    try {
      tx.abort();
    } catch {
      // 忽略
    }
    throw err;
  }
}

function normalizeContactFpr(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const norm = raw.replace(/\s+/g, "").toLowerCase();
  return norm ? norm : null;
}

function isMsgIdIndexClean(m: { msgId?: unknown }): boolean {
  if (m.msgId == null) return true;
  if (typeof m.msgId !== "string") return false;
  const trimmed = m.msgId.trim();
  return trimmed.length === 0 || m.msgId === trimmed;
}

function isIndexUnavailableError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = (err as { name?: unknown }).name;
  return name === "NotFoundError" || name === "DataError";
}

const MESSAGE_INDEX_PATHS = {
  by_contact: "contactId",
  by_group: "groupId",
  by_msg_id: "msgId",
} as const;

function tryGetIndex(store: IDBObjectStore, indexName: keyof typeof MESSAGE_INDEX_PATHS): IDBIndex | null {
  if (typeof store.index !== "function") return null;
  if (store.indexNames && typeof store.indexNames.contains === "function" && !store.indexNames.contains(indexName)) {
    return null;
  }
  try {
    const idx = store.index(indexName);
    if (!idx || typeof idx.getAll !== "function" || idx.keyPath !== MESSAGE_INDEX_PATHS[indexName]) return null;
    return idx;
  } catch (err) {
    if (isIndexUnavailableError(err)) return null;
    throw err;
  }
}

async function readMessagesByIndexOrAll(
  store: IDBObjectStore,
  indexName: keyof typeof MESSAGE_INDEX_PATHS,
  key: IDBValidKey,
): Promise<Message[]> {
  const idx = tryGetIndex(store, indexName);
  if (idx) {
    try {
      return await reqPromise<Message[]>(idx.getAll(key));
    } catch (err) {
      if (!isIndexUnavailableError(err)) throw err;
    }
  }
  return reqPromise<Message[]>(store.getAll());
}

// 限制同一事务中同时排队的逐条读取数，避免大量未归属消息堆积请求和 Promise。
const UNASSIGNED_READ_BATCH_SIZE = 256;
const DEFAULT_MESSAGE_PAGE_SIZE = 200;
const MAX_MESSAGE_PAGE_SIZE = 1000;

interface WebMessagePageResult {
  items: Message[];
  nextAfterId: number | null;
  hasMore: boolean;
  maxId: number;
  workspaceEpoch: string;
}

function normalizeMessagePageLimit(raw: unknown): number {
  if (raw === undefined || raw === null) return DEFAULT_MESSAGE_PAGE_SIZE;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error("无效的分页大小");
  }
  return Math.min(MAX_MESSAGE_PAGE_SIZE, Math.max(1, Math.floor(n)));
}

function normalizeOptionalPageId(raw: unknown, label: string): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw)) {
    throw new Error(`无效的分页游标 ${label}`);
  }
  return raw;
}

function buildPrimaryIdRange(afterId: number | null, maxId: number): IDBKeyRange | null {
  if (typeof IDBKeyRange === "undefined") return null;
  if (afterId !== null && typeof IDBKeyRange.bound === "function") {
    return IDBKeyRange.bound(afterId, maxId, true, false);
  }
  if (afterId === null && typeof IDBKeyRange.upperBound === "function") {
    return IDBKeyRange.upperBound(maxId, false);
  }
  return null;
}

async function readMaxMessageId(store: IDBObjectStore): Promise<number> {
  if (typeof store.openKeyCursor === "function") {
    const key = await new Promise<IDBValidKey | null>((resolve, reject) => {
      const req = store.openKeyCursor(null, "prev");
      req.onsuccess = () => resolve(req.result ? req.result.primaryKey : null);
      req.onerror = () => reject(req.error ?? new Error("读取消息高水位游标失败"));
    });
    return typeof key === "number" && Number.isFinite(key) ? key : 0;
  }
  if (typeof store.openCursor === "function") {
    const key = await new Promise<IDBValidKey | null>((resolve, reject) => {
      const req = store.openCursor(null, "prev");
      req.onsuccess = () => resolve(req.result ? req.result.primaryKey : null);
      req.onerror = () => reject(req.error ?? new Error("读取消息高水位游标失败"));
    });
    return typeof key === "number" && Number.isFinite(key) ? key : 0;
  }
  const keys = await reqPromise<IDBValidKey[]>(store.getAllKeys());
  let max = -Infinity;
  for (const k of keys) {
    if (typeof k === "number" && Number.isFinite(k) && k > max) max = k;
  }
  return max === -Infinity ? 0 : max;
}

function collectPageFromCursor(
  tx: IDBTransaction,
  openReq: () => IDBRequest<IDBCursorWithValue | null>,
  opts: {
    afterId: number | null;
    maxId: number;
    fetchLimit: number;
    matches: (m: Message) => boolean;
    indexKey?: IDBValidKey;
    expectedSessionToken: number | undefined;
  },
): Promise<Message[]> {
  return new Promise<Message[]>((resolve, reject) => {
    let req: IDBRequest<IDBCursorWithValue | null>;
    try {
      req = openReq();
    } catch (err) {
      reject(err);
      return;
    }
    const out: Message[] = [];
    let canJumpPrimaryKey =
      opts.indexKey !== undefined &&
      opts.afterId !== null &&
      Number.isSafeInteger(opts.afterId) &&
      opts.afterId < Number.MAX_SAFE_INTEGER;
    let settled = false;
    const done = (rows: Message[]) => {
      if (settled) return;
      settled = true;
      resolve(rows);
    };
    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.onerror = () => fail(req.error ?? new Error("分页游标读取失败"));
    req.onsuccess = () => {
      if (settled) return;
      try {
        assertSessionOrAbort(tx, opts.expectedSessionToken);
      } catch (err) {
        fail(err);
        return;
      }
      const cursor = req.result;
      if (!cursor) {
        done(out);
        return;
      }
      const pk = cursor.primaryKey;
      if (typeof pk !== "number" || !Number.isFinite(pk)) {
        cursor.continue();
        return;
      }
      if (opts.afterId !== null && pk <= opts.afterId) {
        if (canJumpPrimaryKey && typeof cursor.continuePrimaryKey === "function") {
          canJumpPrimaryKey = false;
          try {
            cursor.continuePrimaryKey(opts.indexKey!, opts.afterId + 1);
            return;
          } catch {
            // 运行环境拒绝 continuePrimaryKey 时安全退回顺序推进
          }
        }
        cursor.continue();
        return;
      }
      if (pk > opts.maxId) {
        done(out);
        return;
      }
      const value = cursor.value as Message | undefined;
      if (value && opts.matches(value)) {
        out.push(value);
        if (out.length >= opts.fetchLimit) {
          done(out);
          return;
        }
      }
      cursor.continue();
    };
  });
}

async function readUnassignedViaCursorOrFallback(
  tx: IDBTransaction,
  store: IDBObjectStore,
  range: IDBKeyRange | null,
  afterId: number | null,
  maxId: number,
  fetchLimit: number,
  expectedSessionToken: number | undefined,
): Promise<Message[]> {
  const matches = (m: Message) => m.contactId == null && m.groupId == null;
  if (typeof store.openCursor === "function" && range !== null) {
    return collectPageFromCursor(tx, () => store.openCursor(range, "next"), {
      afterId,
      maxId,
      fetchLimit,
      matches,
      expectedSessionToken,
    });
  }
  const rows = await readUnassignedMessages(store);
  assertSessionOrAbort(tx, expectedSessionToken);
  return rows
    .filter((m) => matches(m) && (afterId === null || m.id > afterId) && m.id <= maxId)
    .sort((a, b) => a.id - b.id)
    .slice(0, fetchLimit);
}

const UNASSIGNED_MAX_SCOPE_CURSORS = 512;
const UNASSIGNED_MAX_WINDOW_SIZE = 16384;

function readBoundedPrimaryKeys(
  tx: IDBTransaction,
  store: IDBObjectStore,
  afterId: number | null,
  maxId: number,
  maxKeys: number,
  expectedSessionToken: number | undefined,
): Promise<number[] | null> {
  const range = buildPrimaryIdRange(afterId, maxId);
  if (range === null || typeof store.openKeyCursor !== "function") {
    return Promise.resolve(null);
  }
  return new Promise<number[] | null>((resolve, reject) => {
    let req: IDBRequest<IDBCursor | null>;
    try {
      req = store.openKeyCursor(range, "next");
    } catch (err) {
      if (isIndexUnavailableError(err)) {
        resolve(null);
        return;
      }
      reject(err);
      return;
    }
    const keys: number[] = [];
    let settled = false;
    const finish = (val: number[] | null) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    req.onerror = () => {
      if (isIndexUnavailableError(req.error)) {
        finish(null);
        return;
      }
      if (!settled) {
        settled = true;
        reject(req.error ?? new Error("读取消息主键游标失败"));
      }
    };
    req.onsuccess = () => {
      if (settled) return;
      try {
        assertSessionOrAbort(tx, expectedSessionToken);
      } catch (err) {
        settled = true;
        reject(err);
        return;
      }
      const cursor = req.result;
      if (!cursor) {
        finish(keys);
        return;
      }
      const pk = cursor.primaryKey;
      if (typeof pk !== "number" || !Number.isFinite(pk)) {
        finish(null);
        return;
      }
      if (afterId !== null && pk <= afterId) {
        cursor.continue();
        return;
      }
      if (pk > maxId) {
        finish(keys);
        return;
      }
      keys.push(pk);
      if (keys.length >= maxKeys) {
        finish(keys);
        return;
      }
      cursor.continue();
    };
  });
}

function collectDistinctIndexKeys(
  tx: IDBTransaction,
  idx: IDBIndex,
  maxScopes: number,
  expectedSessionToken: number | undefined,
): Promise<IDBValidKey[] | null> {
  if (typeof idx.openKeyCursor !== "function") {
    return Promise.resolve(null);
  }
  return new Promise<IDBValidKey[] | null>((resolve, reject) => {
    let req: IDBRequest<IDBCursor | null>;
    try {
      req = idx.openKeyCursor(null, "nextunique");
    } catch (err) {
      if (isIndexUnavailableError(err)) {
        resolve(null);
        return;
      }
      reject(err);
      return;
    }
    const keys: IDBValidKey[] = [];
    let hasPrev = false;
    let prevKey: IDBValidKey | undefined;
    let settled = false;
    const finish = (val: IDBValidKey[] | null) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    req.onerror = () => {
      if (isIndexUnavailableError(req.error)) {
        finish(null);
        return;
      }
      if (!settled) {
        settled = true;
        reject(req.error ?? new Error("读取索引分组游标失败"));
      }
    };
    req.onsuccess = () => {
      if (settled) return;
      try {
        assertSessionOrAbort(tx, expectedSessionToken);
      } catch (err) {
        settled = true;
        reject(err);
        return;
      }
      const cursor = req.result;
      if (!cursor) {
        finish(keys);
        return;
      }
      const k = cursor.key;
      if ((typeof k !== "number" || Number.isNaN(k)) && typeof k !== "string") {
        finish(null);
        return;
      }
      // 防御不实现 nextunique 的替身，避免退化为全索引枚举
      if (hasPrev && k === prevKey) {
        finish(null);
        return;
      }
      hasPrev = true;
      prevKey = k;
      keys.push(k);
      if (keys.length > maxScopes) {
        finish(null);
        return;
      }
      cursor.continue();
    };
  });
}

async function collectAssignedKeysInWindow(
  tx: IDBTransaction,
  byContact: IDBIndex,
  byGroup: IDBIndex,
  contactKeys: IDBValidKey[],
  groupKeys: IDBValidKey[],
  lo: number,
  hi: number,
  expectedSessionToken: number | undefined,
): Promise<Set<number> | null> {
  if (typeof IDBKeyRange === "undefined" || typeof IDBKeyRange.only !== "function") {
    return null;
  }
  const assigned = new Set<number>();
  const scanScope = (idx: IDBIndex, scopeKey: IDBValidKey): Promise<boolean> =>
    new Promise<boolean>((resolve, reject) => {
      let req: IDBRequest<IDBCursor | null>;
      try {
        req = idx.openKeyCursor(IDBKeyRange.only(scopeKey), "next");
      } catch (err) {
        if (isIndexUnavailableError(err)) {
          resolve(false);
          return;
        }
        reject(err);
        return;
      }
      let jumped = false;
      let settled = false;
      const finish = (ok: boolean) => {
        if (settled) return;
        settled = true;
        resolve(ok);
      };
      req.onerror = () => {
        if (isIndexUnavailableError(req.error)) {
          finish(false);
          return;
        }
        if (!settled) {
          settled = true;
          reject(req.error ?? new Error("读取已归属索引游标失败"));
        }
      };
      req.onsuccess = () => {
        if (settled) return;
        try {
          assertSessionOrAbort(tx, expectedSessionToken);
        } catch (err) {
          settled = true;
          reject(err);
          return;
        }
        const cursor = req.result;
        if (!cursor) {
          finish(true);
          return;
        }
        const pk = cursor.primaryKey;
        if (typeof pk !== "number" || !Number.isFinite(pk)) {
          finish(false);
          return;
        }
        if (pk < lo) {
          if (!jumped && typeof cursor.continuePrimaryKey === "function") {
            jumped = true;
            try {
              cursor.continuePrimaryKey(scopeKey, lo);
              return;
            } catch {
              finish(false);
              return;
            }
          }
          finish(false);
          return;
        }
        if (pk > hi) {
          finish(true);
          return;
        }
        assigned.add(pk);
        cursor.continue();
      };
    });
  for (const key of contactKeys) {
    if (!(await scanScope(byContact, key))) return null;
  }
  for (const key of groupKeys) {
    if (!(await scanScope(byGroup, key))) return null;
  }
  return assigned;
}

/** 分页读取未归属消息（无跨会话缓存、不反序列化已归属消息正文）：
 * 1) 若 by_contact 与 by_group 均为空，直接走主键游标 O(fetchLimit)；
 * 2) 常规会话数（<= 512）下使用有界主键窗口游标 + nextunique/continuePrimaryKey 仅扫描窗口内已归属主键；
 * 3) 若会话数超限或运行环境不支持 nextunique/continuePrimaryKey，则在有界主键窗口内配合单页索引主键集合过滤（绝不枚举全范围主键）。 */
async function readUnassignedMessagePage(
  tx: IDBTransaction,
  store: IDBObjectStore,
  afterId: number | null,
  maxId: number,
  fetchLimit: number,
  expectedSessionToken: number | undefined,
): Promise<Message[]> {
  const byContact = tryGetIndex(store, "by_contact");
  const byGroup = tryGetIndex(store, "by_group");
  const range = buildPrimaryIdRange(afterId, maxId);
  if (!byContact || !byGroup || range === null) {
    return readUnassignedViaCursorOrFallback(tx, store, range, afterId, maxId, fetchLimit, expectedSessionToken);
  }

  // 快速路径：没有任何已归属消息时直接按主键游标读取本页，零索引枚举
  if (typeof byContact.count === "function" && typeof byGroup.count === "function") {
    let contactCount: number | null = null;
    let groupCount: number | null = null;
    try {
      const cReq = byContact.count();
      const gReq = byGroup.count();
      [contactCount, groupCount] = await Promise.all([
        reqPromise<number>(cReq),
        reqPromise<number>(gReq),
      ]);
    } catch (err) {
      if (!isIndexUnavailableError(err)) throw err;
    }
    assertSessionOrAbort(tx, expectedSessionToken);
    if (contactCount === 0 && groupCount === 0) {
      return readUnassignedViaCursorOrFallback(tx, store, range, afterId, maxId, fetchLimit, expectedSessionToken);
    }
  }

  let contactScopes: IDBValidKey[] | null = null;
  let groupScopes: IDBValidKey[] | null = null;
  if (typeof store.openKeyCursor === "function") {
    contactScopes = await collectDistinctIndexKeys(tx, byContact, UNASSIGNED_MAX_SCOPE_CURSORS, expectedSessionToken);
    if (contactScopes !== null) {
      groupScopes = await collectDistinctIndexKeys(
        tx,
        byGroup,
        UNASSIGNED_MAX_SCOPE_CURSORS - contactScopes.length,
        expectedSessionToken,
      );
    }
  }

  let fallbackAssignedSet: Set<IDBValidKey> | null = null;
  const ensureFallbackAssignedSet = async (): Promise<Set<IDBValidKey> | null> => {
    if (fallbackAssignedSet !== null) return fallbackAssignedSet;
    if (typeof byContact.getAllKeys !== "function" || typeof byGroup.getAllKeys !== "function") {
      return null;
    }
    let contactKeys: IDBValidKey[];
    let groupKeys: IDBValidKey[];
    try {
      const cReq = byContact.getAllKeys();
      const gReq = byGroup.getAllKeys();
      [contactKeys, groupKeys] = await Promise.all([
        reqPromise<IDBValidKey[]>(cReq),
        reqPromise<IDBValidKey[]>(gReq),
      ]);
    } catch (err) {
      if (!isIndexUnavailableError(err)) throw err;
      return null;
    }
    assertSessionOrAbort(tx, expectedSessionToken);
    if (
      !contactKeys.every((k) => typeof k === "number" || typeof k === "string") ||
      !groupKeys.every((k) => typeof k === "number" || typeof k === "string")
    ) {
      return null;
    }
    const set = new Set<IDBValidKey>();
    for (const k of contactKeys) set.add(k);
    for (const k of groupKeys) set.add(k);
    fallbackAssignedSet = set;
    return set;
  };

  let useScopeCursors = contactScopes !== null && groupScopes !== null;
  let cursorAfter = afterId;
  let windowSize = Math.min(UNASSIGNED_MAX_WINDOW_SIZE, fetchLimit);
  const out: Message[] = [];

  while (out.length < fetchLimit) {
    const windowKeys = await readBoundedPrimaryKeys(
      tx,
      store,
      cursorAfter,
      maxId,
      windowSize,
      expectedSessionToken,
    );
    if (windowKeys === null) {
      return readUnassignedViaCursorOrFallback(tx, store, buildPrimaryIdRange(cursorAfter, maxId), cursorAfter, maxId, fetchLimit - out.length, expectedSessionToken).then((rest) => [...out, ...rest]);
    }
    if (windowKeys.length === 0) break;

    const lo = windowKeys[0];
    const hi = windowKeys[windowKeys.length - 1];
    let assignedInWindow: Set<IDBValidKey> | null = null;
    if (useScopeCursors) {
      assignedInWindow = await collectAssignedKeysInWindow(
        tx,
        byContact,
        byGroup,
        contactScopes!,
        groupScopes!,
        lo,
        hi,
        expectedSessionToken,
      );
      if (assignedInWindow === null) {
        useScopeCursors = false;
      }
    }
    if (!useScopeCursors) {
      assignedInWindow = await ensureFallbackAssignedSet();
      if (assignedInWindow === null) {
        return readUnassignedViaCursorOrFallback(
          tx,
          store,
          buildPrimaryIdRange(cursorAfter, maxId),
          cursorAfter,
          maxId,
          fetchLimit - out.length,
          expectedSessionToken,
        ).then((rest) => [...out, ...rest]);
      }
    }

    const candidateKeys = windowKeys.filter((k) => !assignedInWindow!.has(k));
    const beforeCount = out.length;
    let idx = 0;
    while (idx < candidateKeys.length && out.length < fetchLimit) {
      const batch = candidateKeys.slice(idx, idx + (fetchLimit - out.length));
      idx += batch.length;
      const values = await Promise.all(batch.map((key) => reqPromise<Message | undefined>(store.get(key))));
      assertSessionOrAbort(tx, expectedSessionToken);
      for (const row of values) {
        if (row != null && row.contactId == null && row.groupId == null) {
          out.push(row);
          if (out.length >= fetchLimit) break;
        }
      }
    }
    if (out.length >= fetchLimit || windowKeys.length < windowSize || hi >= maxId) {
      break;
    }
    cursorAfter = hi;
    const added = out.length - beforeCount;
    if (added === 0) {
      windowSize = Math.min(UNASSIGNED_MAX_WINDOW_SIZE, windowSize * 2);
    } else if (added * 4 >= windowKeys.length) {
      windowSize = Math.min(UNASSIGNED_MAX_WINDOW_SIZE, Math.max(fetchLimit - out.length, 1));
    }
  }
  return out;
}

async function readScopedMessagePage(
  tx: IDBTransaction,
  store: IDBObjectStore,
  indexName: "by_contact" | "by_group",
  key: IDBValidKey,
  matches: (m: Message) => boolean,
  afterId: number | null,
  maxId: number,
  fetchLimit: number,
  expectedSessionToken: number | undefined,
): Promise<Message[]> {
  const idx = tryGetIndex(store, indexName);
  if (
    idx &&
    typeof idx.openCursor === "function" &&
    typeof IDBKeyRange !== "undefined" &&
    typeof IDBKeyRange.only === "function"
  ) {
    try {
      return await collectPageFromCursor(tx, () => idx.openCursor(IDBKeyRange.only(key), "next"), {
        afterId,
        maxId,
        fetchLimit,
        matches,
        indexKey: key,
        expectedSessionToken,
      });
    } catch (err) {
      if (!isIndexUnavailableError(err)) throw err;
    }
  }
  const range = buildPrimaryIdRange(afterId, maxId);
  if (typeof store.openCursor === "function" && range !== null) {
    return collectPageFromCursor(tx, () => store.openCursor(range, "next"), {
      afterId,
      maxId,
      fetchLimit,
      matches,
      expectedSessionToken,
    });
  }
  const rows = await readMessagesByIndexOrAll(store, indexName, key);
  assertSessionOrAbort(tx, expectedSessionToken);
  return rows
    .filter((m) => matches(m) && (afterId === null || m.id > afterId) && m.id <= maxId)
    .sort((a, b) => a.id - b.id)
    .slice(0, fetchLimit);
}

async function executeMessagePageQuery(
  scope: { kind: "contact"; contactId: number } | { kind: "group"; groupId: string } | { kind: "unassigned" } | { kind: "empty" },
  args: Record<string, unknown>,
): Promise<WebMessagePageResult> {
  const afterId = normalizeOptionalPageId(args.afterId, "afterId");
  const requestedMaxId = normalizeOptionalPageId(args.maxId, "maxId");
  const pageLimit = normalizeMessagePageLimit(args.limit);
  const fetchLimit = pageLimit + 1;
  const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
  const expectedSessionToken =
    typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
  assertActiveWriteSession(expectedSessionToken);
  return runTx([STORE_META, STORE_MESSAGES], "readonly", async (tx) => {
    const curEpoch = await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
    assertSessionOrAbort(tx, expectedSessionToken);
    const store = tx.objectStore(STORE_MESSAGES);
    const effectiveMaxId = requestedMaxId ?? (await readMaxMessageId(store));
    assertSessionOrAbort(tx, expectedSessionToken);
    if (
      scope.kind === "empty" ||
      effectiveMaxId < 0 ||
      (afterId !== null && afterId >= effectiveMaxId)
    ) {
      return {
        items: [],
        nextAfterId: null,
        hasMore: false,
        maxId: effectiveMaxId,
        workspaceEpoch: curEpoch,
      };
    }
    let fetched: Message[];
    if (scope.kind === "unassigned") {
      fetched = await readUnassignedMessagePage(tx, store, afterId, effectiveMaxId, fetchLimit, expectedSessionToken);
    } else if (scope.kind === "group") {
      fetched = await readScopedMessagePage(
        tx,
        store,
        "by_group",
        scope.groupId,
        (m) => m.groupId === scope.groupId,
        afterId,
        effectiveMaxId,
        fetchLimit,
        expectedSessionToken,
      );
    } else {
      fetched = await readScopedMessagePage(
        tx,
        store,
        "by_contact",
        scope.contactId,
        (m) => m.contactId === scope.contactId,
        afterId,
        effectiveMaxId,
        fetchLimit,
        expectedSessionToken,
      );
    }
    assertSessionOrAbort(tx, expectedSessionToken);
    const hasMore = fetched.length > pageLimit;
    const items = (hasMore ? fetched.slice(0, pageLimit) : fetched).map((m) => ({
      ...m,
      channel: m.channel ?? null,
      endpointId: m.endpointId ?? null,
    }));
    const nextAfterId = hasMore && items.length > 0 ? items[items.length - 1].id : null;
    return { items, nextAfterId, hasMore, maxId: effectiveMaxId, workspaceEpoch: curEpoch };
  });
}

/** IndexedDB 不索引 null/undefined。用主键差集找未归属候选，调用方再核对消息归属。 */
async function readUnassignedMessages(store: IDBObjectStore): Promise<Message[]> {
  const byContact = tryGetIndex(store, "by_contact");
  const byGroup = tryGetIndex(store, "by_group");
  if (
    byContact &&
    byGroup &&
    typeof store.getAllKeys === "function" &&
    typeof byContact.getAllKeys === "function" &&
    typeof byGroup.getAllKeys === "function"
  ) {
    let allKeys: IDBValidKey[];
    let contactKeys: IDBValidKey[];
    let groupKeys: IDBValidKey[];
    try {
      const allReq = store.getAllKeys();
      const contactReq = byContact.getAllKeys();
      const groupReq = byGroup.getAllKeys();
      [allKeys, contactKeys, groupKeys] = await Promise.all([
        reqPromise<IDBValidKey[]>(allReq),
        reqPromise<IDBValidKey[]>(contactReq),
        reqPromise<IDBValidKey[]>(groupReq),
      ]);
    } catch (err) {
      if (!isIndexUnavailableError(err)) throw err;
      return reqPromise<Message[]>(store.getAll());
    }
    if (
      allKeys.every((k) => typeof k === "number" || typeof k === "string") &&
      contactKeys.every((k) => typeof k === "number" || typeof k === "string") &&
      groupKeys.every((k) => typeof k === "number" || typeof k === "string")
    ) {
      const assigned = new Set<IDBValidKey>();
      for (const k of contactKeys) assigned.add(k);
      for (const k of groupKeys) assigned.add(k);
      const candidateKeys = allKeys.filter((k) => !assigned.has(k));
      // 如果大部分消息都未归属，单次批量读取比为每条消息创建请求更合适。
      if (candidateKeys.length > UNASSIGNED_READ_BATCH_SIZE && candidateKeys.length > assigned.size) {
        return reqPromise<Message[]>(store.getAll());
      }
      const rows: Message[] = [];
      for (let start = 0; start < candidateKeys.length; start += UNASSIGNED_READ_BATCH_SIZE) {
        const batch = candidateKeys.slice(start, start + UNASSIGNED_READ_BATCH_SIZE);
        const values = await Promise.all(batch.map((key) => reqPromise<Message | undefined>(store.get(key))));
        for (const row of values) {
          if (row != null) rows.push(row);
        }
      }
      return rows;
    }
  }
  return reqPromise<Message[]>(store.getAll());
}

/** 仅在已知库内存在历史未 trim msgId（"0"）时调用：按目标会话索引缩小去重检查范围，避免全库扫描。 */
async function readMessagesInCandidateScope(
  store: IDBObjectStore,
  candidate: Omit<Message, "id">,
): Promise<Message[]> {
  if (candidate.groupId !== null && candidate.groupId !== undefined) {
    if (typeof candidate.groupId === "string") {
      return readMessagesByIndexOrAll(store, "by_group", candidate.groupId);
    }
    return reqPromise<Message[]>(store.getAll());
  }
  if (candidate.contactId !== null && candidate.contactId !== undefined) {
    if (typeof candidate.contactId === "number" && !Number.isNaN(candidate.contactId)) {
      return readMessagesByIndexOrAll(store, "by_contact", candidate.contactId);
    }
    return reqPromise<Message[]>(store.getAll());
  }
  return readUnassignedMessages(store);
}

/** 统一消息查重（严格保持主键升序先命中语义）：
 * - 仅当 by_msg_id 可用且 clean === "1" 时走 by_msg_id 精确查找
 * - clean === "0"（含历史未 trim msgId）按目标会话索引/未归属差集取候选，避免提前命中较大主键的精确记录
 * - clean 未知时对非空库做一次全量判定并持久化标记，对空库直接标记 "1"
 * - 缺索引时安全回退 store.getAll() */
async function findExistingMessageForDedup(
  tx: IDBTransaction,
  metaStore: IDBObjectStore,
  store: IDBObjectStore,
  candidate: Omit<Message, "id"> & { msgId: string },
  trimmedMsgId: string,
  expectedSessionToken: number | undefined,
): Promise<Message | undefined> {
  const msgIdIdx = tryGetIndex(store, "by_msg_id");
  let candidates: Message[];
  if (!msgIdIdx) {
    candidates = await reqPromise<Message[]>(store.getAll());
    assertSessionOrAbort(tx, expectedSessionToken);
  } else {
    const indexCleanState = await reqPromise<string | undefined>(metaStore.get(WEB_MSG_ID_INDEX_CLEAN_KEY));
    assertSessionOrAbort(tx, expectedSessionToken);
    if (indexCleanState === "1") {
      candidates = await readMessagesByIndexOrAll(store, "by_msg_id", trimmedMsgId);
      assertSessionOrAbort(tx, expectedSessionToken);
    } else if (indexCleanState === "0") {
      candidates = await readMessagesInCandidateScope(store, candidate);
      assertSessionOrAbort(tx, expectedSessionToken);
    } else {
      let count: number | null = null;
      if (typeof store.count === "function") {
        count = await reqPromise<number>(store.count());
        assertSessionOrAbort(tx, expectedSessionToken);
      }
      if (count === 0) {
        await reqPromise(metaStore.put("1", WEB_MSG_ID_INDEX_CLEAN_KEY));
        assertSessionOrAbort(tx, expectedSessionToken);
        return undefined;
      }
      candidates = await reqPromise<Message[]>(store.getAll());
      assertSessionOrAbort(tx, expectedSessionToken);
      const nextState = candidates.some((x) => !isMsgIdIndexClean(x)) ? "0" : "1";
      await reqPromise(metaStore.put(nextState, WEB_MSG_ID_INDEX_CLEAN_KEY));
      assertSessionOrAbort(tx, expectedSessionToken);
    }
  }
  return candidates.find((x) => isSameMessageDedupTuple(x, candidate));
}

function isSameMessageDedupTuple(a: Message, b: Omit<Message, "id"> & { msgId: string }): boolean {
  const aMsgId = (a.msgId ?? "").trim();
  const bMsgId = (b.msgId ?? "").trim();
  if (!aMsgId || !bMsgId || aMsgId !== bMsgId) return false;
  if ((a.contactId ?? null) !== (b.contactId ?? null)) return false;
  if ((a.groupId ?? null) !== (b.groupId ?? null)) return false;
  if (a.direction !== b.direction) return false;
  if (b.groupId != null && b.direction === "in") {
    return (a.senderFpr ?? "").toLowerCase() === (b.senderFpr ?? "").toLowerCase();
  }
  return true;
}

async function writeGateMeta(gateStore: IDBObjectStore, gate: WebGateMeta): Promise<void> {
  await reqPromise(gateStore.put(gate, GATE_PRIMARY_KEY));
}

export async function webDbInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  switch (cmd) {
    case "profile_list": {
      const reg = loadWebProfileRegistry();
      const currentBound = ensureBoundProfileId();
      const activeId = reg.profiles.some((p) => p.id === currentBound)
        ? currentBound
        : reg.activeProfileId;
      const snap: ProfileRegistrySnapshot = {
        activeProfileId: activeId,
        profiles: reg.profiles.map((p) => ({ ...p })),
      };
      return snap as unknown as T;
    }
    case "profile_create": {
      const reg = loadWebProfileRegistry();
      if (reg.profiles.length >= MAX_PROFILES) {
        throw new Error(`最多支持同时保存 ${MAX_PROFILES} 个本地身份档案`);
      }
      const randBytes = new Uint8Array(6);
      if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
        crypto.getRandomValues(randBytes);
      } else {
        for (let i = 0; i < randBytes.length; i++) randBytes[i] = Math.floor(Math.random() * 256);
      }
      let hex = "";
      for (const b of randBytes) hex += b.toString(16).padStart(2, "0");
      const id = `p_${hex}`;
      const ts = Date.now();
      const summary: ProfileSummary = {
        id,
        label: sanitizeWebProfileLabel(args.label, `身份 ${reg.profiles.length + 1}`),
        fingerprintPrefix: null,
        createdAt: ts,
        lastUsedAt: ts,
      };
      reg.profiles.push(summary);
      saveWebProfileRegistry(reg);
      return { ...summary } as unknown as T;
    }
    case "profile_switch": {
      const targetId = validateWebProfileId(String(args.profileId ?? ""));
      const reg = loadWebProfileRegistry();
      const found = reg.profiles.find((p) => p.id === targetId);
      if (!found) throw new Error(`目标身份档案不存在: ${targetId}`);
      await closeActiveDb();
      boundProfileId = targetId;
      reg.activeProfileId = targetId;
      found.lastUsedAt = Date.now();
      saveWebProfileRegistry(reg);
      webLockGen += 1;
      const res: ProfileSwitchResult = {
        activeProfileId: boundProfileId,
        profiles: reg.profiles.map((p) => ({ ...p })),
        lockGen: webLockGen,
      };
      return res as unknown as T;
    }
    case "profile_update_meta": {
      const targetId = validateWebProfileId(String(args.profileId ?? ""));
      const reg = loadWebProfileRegistry();
      const found = reg.profiles.find((p) => p.id === targetId);
      if (!found) throw new Error(`身份档案不存在: ${targetId}`);
      if (typeof args.label === "string" && args.label.trim()) {
        found.label = sanitizeWebProfileLabel(args.label, found.label);
      }
      if (typeof args.fingerprintPrefix === "string") {
        found.fingerprintPrefix = sanitizeWebFingerprintPrefix(args.fingerprintPrefix);
      }
      saveWebProfileRegistry(reg);
      return { ...found } as unknown as T;
    }
    case "profile_delete": {
      const targetId = validateWebProfileId(String(args.profileId ?? ""));
      if (targetId === DEFAULT_PROFILE_ID) {
        throw new Error("默认身份档案受保护，不可直接移除；如需清空该身份数据，请在设置中执行清除本机数据");
      }
      const reg = loadWebProfileRegistry();
      if (!reg.profiles.some((p) => p.id === targetId)) {
        throw new Error(`目标身份档案不存在: ${targetId}`);
      }
      const currentBound = ensureBoundProfileId();
      const deletingBound = currentBound === targetId;
      const targetDbName = dbNameForProfile(targetId);
      if (deletingBound) {
        await closeActiveDb();
      }
      // P1-01: 先完整删除目标 IndexedDB（若被其他标签页占用则直接拒绝且不改写注册表），再提交注册表更新
      await deleteIndexedDbByName(targetDbName);

      // R2-P2-04: 异步删除完成后重新读取最新注册表，避免覆盖并发标签页在等待期间的新增/重命名更新
      const freshReg = loadWebProfileRegistry();
      const remaining = freshReg.profiles.filter((p) => p.id !== targetId);
      if (remaining.length === 0) {
        throw new Error("至少需保留默认身份档案，无法移除最后一个身份");
      }
      const ts = Date.now();
      const nextFallbackId =
        remaining.find((p) => p.id === DEFAULT_PROFILE_ID)?.id ?? remaining[0].id;
      freshReg.profiles = remaining;
      if (deletingBound) {
        boundProfileId = nextFallbackId;
        webLockGen += 1;
      }
      if (
        freshReg.activeProfileId === targetId ||
        !remaining.some((p) => p.id === freshReg.activeProfileId)
      ) {
        freshReg.activeProfileId = nextFallbackId;
        const nextEntry = remaining.find((p) => p.id === nextFallbackId);
        if (nextEntry) nextEntry.lastUsedAt = ts;
      }
      saveWebProfileRegistry(freshReg);
      const res: ProfileDeleteResult = {
        activeProfileId: boundProfileId ?? freshReg.activeProfileId,
        profiles: freshReg.profiles.map((p) => ({ ...p })),
        lockGen: webLockGen,
      };
      return res as unknown as T;
    }
    case "security_posture": {
      const posture: SecurityPosture = {
        ramEncryptedCustody: false,
        kdfDefault: "ARGON2ID",
        coreDumpDisabled: false,
        dumpableDisabled: false,
        debuggerAttachBlocked: false,
        mlockSupported: false,
        backupExcluded: false,
        keystoreBackend: "web_browser_none",
      };
      return posture as unknown as T;
    }
    case "identity_gate_status": {
      // 仅读取轻量 gate_meta 仓，锁屏前绝不把完整私钥记录读入 JS 内存（P1-01）
      const gate = await runTx([STORE_GATE], "readonly", (tx) =>
        reqPromise<WebGateMeta | undefined>(tx.objectStore(STORE_GATE).get(GATE_PRIMARY_KEY)),
      );
      if (gate) {
        return gate as unknown as T;
      }
      return { exists: false, hasPassphrase: false, workspaceEpoch: "" } as unknown as T;
    }
    case "identity_get": {
      const val = await runTx([STORE_META], "readonly", (tx) =>
        reqPromise<Identity | undefined>(tx.objectStore(STORE_META).get("identity")),
      );
      return (val ?? null) as unknown as T;
    }
    case "identity_save": {
      const id = { ...(args.identity as Identity) };
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const [prev, curEpoch] = await Promise.all([
          reqPromise<Identity | undefined>(metaStore.get("identity")),
          reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY)),
        ]);
        if (prev && prev.fingerprint.toLowerCase() !== id.fingerprint.toLowerCase()) {
          throw new Error("本机已存在其他身份，拒绝覆盖不同密钥环（请先显式清空原数据）");
        }
        if (expectedEpoch !== undefined && (curEpoch ?? "") !== expectedEpoch) {
          throw new WorkspaceEpochMismatchError();
        }
        if (prev?.pqKeys && !id.pqKeys) {
          throw new Error("拒绝清除已有抗量子密钥环（pqKeys 不能为空）");
        }
        const nextEpoch = nextEpochToken(curEpoch);
        await reqPromise(metaStore.put(id, "identity"));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!id.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
      });
      return id as unknown as T;
    }
    case "identity_create_if_empty": {
      const id = { ...(args.identity as Identity) };
      const out = await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const existing = await reqPromise<Identity | undefined>(metaStore.get("identity"));
        if (existing) {
          throw new Error("本机已存在身份，已阻止覆盖。如需替换请先显式清空原数据。");
        }
        const prevEpoch = await reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY));
        const nextEpoch = nextEpochToken(prevEpoch);
        await reqPromise(metaStore.put(id, "identity"));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!id.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "identity_update_guarded": {
      const id = { ...(args.identity as Identity) };
      const expectedEpoch = String(args.expectedEpoch ?? "");
      const out = await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const [existing, curEpoch] = await Promise.all([
          reqPromise<Identity | undefined>(metaStore.get("identity")),
          reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY)),
        ]);
        if (!existing) throw new Error("当前身份不存在或已被清理，无法更新");
        if (!expectedEpoch || (curEpoch ?? "") !== expectedEpoch) {
          throw new WorkspaceEpochMismatchError();
        }
        if (existing.fingerprint.toLowerCase() !== id.fingerprint.toLowerCase()) {
          throw new Error("拒绝以不同指纹覆盖既有身份");
        }
        if (existing.pqKeys && !id.pqKeys) {
          throw new Error("拒绝清除已有抗量子密钥环（pqKeys 不能为空）");
        }
        const nextEpoch = nextEpochToken(curEpoch);
        await reqPromise(metaStore.put(id, "identity"));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!id.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "restore_full_backup_atomic": {
      // 单事务原子恢复身份、证书与吊销记录；拒绝覆盖非空身份，任何写入失败全事务回滚（P0-05）
      const id = { ...(args.identity as Identity) };
      const entries = Array.isArray(args.settingsEntries) ? (args.settingsEntries as SettingEntry[]) : [];
      const out = await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const existing = await reqPromise<Identity | undefined>(metaStore.get("identity"));
        if (existing) {
          throw new Error("本机已存在身份，无法覆盖恢复完整备份。请先显式清空原数据。");
        }
        const prevEpoch = await reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY));
        const nextEpoch = nextEpochToken(prevEpoch);
        await reqPromise(metaStore.put(id, "identity"));
        for (const item of entries) {
          await reqPromise(metaStore.put(String(item.value ?? ""), `setting:${String(item.key ?? "")}`));
        }
        await reqPromise(metaStore.put("0", FAILED_UNLOCK_COUNT_META_KEY));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!id.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "commit_replacement_workspace_atomic": {
      // 单事务原子提交替换工作区（身份 + 设置 + 全部联系人与初始消息），任一步骤异常全事务回滚（R2-P1-01）
      const id = { ...(args.identity as Identity) };
      const entries = Array.isArray(args.settingsEntries) ? (args.settingsEntries as SettingEntry[]) : [];
      const contacts = Array.isArray(args.contacts) ? (args.contacts as ReplacementContactInput[]) : [];
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const out = await runTx(
        [STORE_META, STORE_GATE, STORE_CONTACTS, STORE_MESSAGES, STORE_GROUPS, STORE_PARTIALS, STORE_FILE_TRANSFERS],
        "readwrite",
        async (tx) => {
          const metaStore = tx.objectStore(STORE_META);
          const gateStore = tx.objectStore(STORE_GATE);
          const contactStore = tx.objectStore(STORE_CONTACTS);
          const messageStore = tx.objectStore(STORE_MESSAGES);
          const groupStore = tx.objectStore(STORE_GROUPS);
          const partialStore = tx.objectStore(STORE_PARTIALS);
          const transferStore = tx.objectStore(STORE_FILE_TRANSFERS);
          // R3-P1-02: 同一事务内强制校验身份与全部工作区数据仓均为空，杜绝残留联系人/消息/群组被带入替换工作区
          const [existing, contactCount, msgCount, groupCount, partialCount, transferCount] = await Promise.all([
            reqPromise<Identity | undefined>(metaStore.get("identity")),
            reqPromise<number>(contactStore.count()),
            reqPromise<number>(messageStore.count()),
            reqPromise<number>(groupStore.count()),
            reqPromise<number>(partialStore.count()),
            reqPromise<number>(transferStore.count()),
          ]);
          if (existing) {
            throw new Error("本机已存在身份，拒绝原子写入替换工作区");
          }
          if (contactCount > 0 || msgCount > 0 || groupCount > 0 || partialCount > 0 || transferCount > 0) {
            throw new Error("工作区非空（存在残留联系人、消息、群组或传输记录），拒绝原子写入替换工作区");
          }
        const prevEpoch = await reqPromise<string | undefined>(metaStore.get(WORKSPACE_EPOCH_META_KEY));
        if (expectedEpoch && expectedEpoch !== "__EMPTY__" && (prevEpoch ?? "") !== expectedEpoch) {
          throw new WorkspaceEpochMismatchError("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，替换工作区提交已中止");
        }
        const nextEpoch = nextEpochToken(prevEpoch);
        await reqPromise(metaStore.put(id, "identity"));
        for (const item of entries) {
          await reqPromise(metaStore.put(String(item.value ?? ""), `setting:${String(item.key ?? "")}`));
        }
        await reqPromise(metaStore.put("0", FAILED_UNLOCK_COUNT_META_KEY));
        let allMsgIdsClean = true;
        for (const c of contacts) {
          const contactId = Number(
            await reqPromise(
              contactStore.add({
                name: c.name,
                publicKey: c.publicKey,
                fingerprint: c.fingerprint,
                verified: !!c.verified,
                createdAt: c.createdAt,
              }),
            ),
          );
          for (const m of c.messages ?? []) {
            if (!isMsgIdIndexClean(m)) {
              allMsgIdsClean = false;
            }
            await reqPromise(
              messageStore.add({
                contactId,
                groupId: null,
                direction: m.direction,
                body: m.body,
                msgId: m.msgId,
                blocks: [...m.blocks],
                signatureOk: !!m.signatureOk,
                status: m.status,
                senderFpr: m.senderFpr,
                createdAt: m.createdAt,
              }),
            );
          }
        }
        await reqPromise(metaStore.put(allMsgIdsClean ? "1" : "0", WEB_MSG_ID_INDEX_CLEAN_KEY));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!id.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "failed_unlock_increment": {
      const fallbackLimit = Number(args.limit ?? 0);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const out = await runTx([STORE_META], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const existing = await reqPromise<Identity | undefined>(store.get("identity"));
        if (!existing) {
          throw new WorkspaceEpochMismatchError("身份已不存在，停止递增失败次数");
        }
        const curEpoch = await assertExpectedEpoch(store, expectedEpoch);
        const [rawCount, rawLimit] = await Promise.all([
          reqPromise<string | undefined>(store.get(FAILED_UNLOCK_COUNT_META_KEY)),
          reqPromise<string | undefined>(store.get(FAILED_WIPE_LIMIT_META_KEY)),
        ]);
        const effectiveLimit = rawLimit != null ? parseFailedWipeLimit(rawLimit) : fallbackLimit;
        const cur = Number.isFinite(Number(rawCount)) && Number(rawCount) >= 0 ? Math.floor(Number(rawCount)) : 0;
        const next = cur + 1;
        await reqPromise(store.put(String(next), FAILED_UNLOCK_COUNT_META_KEY));
        return { count: next, reachedLimit: effectiveLimit > 0 && next >= effectiveLimit, workspaceEpoch: curEpoch };
      });
      return out as unknown as T;
    }
    case "failed_unlock_reset": {
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const out = await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const existing = await reqPromise<Identity | undefined>(metaStore.get("identity"));
        if (!existing) {
          throw new WorkspaceEpochMismatchError("身份已不存在，跳过重置失败次数");
        }
        const curEpoch = await assertExpectedEpoch(metaStore, expectedEpoch);
        // P0-08: 解锁清零失败计数时同步推进工作区代次，令此前同代次挂起的旧抹除决定立即失效
        const nextEpoch = nextEpochToken(curEpoch);
        await reqPromise(metaStore.put("0", FAILED_UNLOCK_COUNT_META_KEY));
        await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        await writeGateMeta(gateStore, {
          exists: true,
          hasPassphrase: !!existing.hasPassphrase,
          workspaceEpoch: nextEpoch,
        });
        return { workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "contacts_list": {
      const rows = await runTx([STORE_CONTACTS], "readonly", (tx) =>
        reqPromise<Contact[]>(tx.objectStore(STORE_CONTACTS).getAll()),
      );
      rows.sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      return rows as unknown as T;
    }
    case "contact_add": {
      const raw = { ...(args.contact as Record<string, unknown>) };
      delete raw.id;
      const normFpr = normalizeContactFpr(raw.fingerprint);
      raw.fingerprint = normFpr;
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      const saved = await runTx([STORE_META, STORE_CONTACTS], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        await assertExpectedEpoch(metaStore, expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_CONTACTS);
        if (normFpr) {
          const all = await reqPromise<Contact[]>(store.getAll());
          assertSessionOrAbort(tx, expectedSessionToken);
          const dup = all.find((x) => normalizeContactFpr(x.fingerprint) === normFpr);
          if (dup) return dup;
        }
        assertSessionOrAbort(tx, expectedSessionToken);
        const key = await reqPromise<IDBValidKey>(store.add(raw));
        if (clockEntry) {
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(metaStore.put(String(clockEntry.value ?? ""), `setting:${String(clockEntry.key ?? "")}`));
        }
        return { ...(raw as Omit<Contact, "id">), id: Number(key) } as Contact;
      });
      return saved as unknown as T;
    }
    case "contact_update": {
      const incoming = args.contact as Contact;
      const normFpr = normalizeContactFpr(incoming.fingerprint);
      const c: Contact = { ...incoming, fingerprint: normFpr };
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_CONTACTS], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        await assertExpectedEpoch(metaStore, expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_CONTACTS);
        if (normFpr) {
          const all = await reqPromise<Contact[]>(store.getAll());
          assertSessionOrAbort(tx, expectedSessionToken);
          if (all.some((x) => x.id !== c.id && normalizeContactFpr(x.fingerprint) === normFpr)) {
            throw new Error("联系人指纹冲突：已存在相同指纹的其他联系人");
          }
        }
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(store.put(c));
        if (clockEntry) {
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(metaStore.put(String(clockEntry.value ?? ""), `setting:${String(clockEntry.key ?? "")}`));
        }
      });
      return c as unknown as T;
    }
    case "contact_delete": {
      const id = Number(args.id);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_CONTACTS, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const msgStore = tx.objectStore(STORE_MESSAGES);
        const all = await reqPromise<Message[]>(msgStore.getAll());
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_CONTACTS).delete(id));
        for (const m of all) {
          if (m.contactId === id) {
            assertSessionOrAbort(tx, expectedSessionToken);
            await reqPromise(msgStore.delete(m.id));
          }
        }
      });
      return null as unknown as T;
    }
    case "contact_delete_guarded": {
      const id = Number(args.id);
      const maxTs = typeof args.maxMessageCreatedAt === "number" ? args.maxMessageCreatedAt : null;
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      const tombstoneEntry = (args.tombstoneEntry as SettingEntry | null | undefined) ?? null;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      const out = await runTx([STORE_META, STORE_CONTACTS, STORE_MESSAGES], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const contactStore = tx.objectStore(STORE_CONTACTS);
        const msgStore = tx.objectStore(STORE_MESSAGES);
        await assertExpectedEpoch(metaStore, expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const existing = await reqPromise<Contact | undefined>(contactStore.get(id));
        assertSessionOrAbort(tx, expectedSessionToken);
        if (!existing) {
          if (clockEntry) {
            await reqPromise(metaStore.put(String(clockEntry.value ?? ""), `setting:${String(clockEntry.key ?? "")}`));
          }
          if (tombstoneEntry) {
            assertSessionOrAbort(tx, expectedSessionToken);
            await reqPromise(
              metaStore.put(String(tombstoneEntry.value ?? ""), `setting:${String(tombstoneEntry.key ?? "")}`),
            );
          }
          return { deleted: false, reason: "not_found" } as ContactDeleteResult;
        }
        const allMsgs = await reqPromise<Message[]>(msgStore.getAll());
        const rawConflicts = await reqPromise<unknown[]>(metaStore.get(MESSAGES_CONFLICTS_META_KEY));
        assertSessionOrAbort(tx, expectedSessionToken);
        const targetMsgs = allMsgs.filter((m) => m.contactId === id);
        const allConflicts = Array.isArray(rawConflicts)
          ? (rawConflicts as Array<{ contactId?: number | null; origContactId?: number | null; createdAt?: number }>)
          : [];
        if (maxTs != null) {
          let latest = -Infinity;
          for (const m of targetMsgs) {
            if (m.createdAt > latest) latest = m.createdAt;
          }
          // R2-P1-02: 同步核查迁移归档冲突表中的消息时间，确保旧删除绝不能绕过已归档的较新记录
          for (const c of allConflicts) {
            if ((c.contactId === id || c.origContactId === id) && typeof c.createdAt === "number" && c.createdAt > latest) {
              latest = c.createdAt;
            }
          }
          if (latest > maxTs) {
            return { deleted: false, reason: "newer_message" } as ContactDeleteResult;
          }
        }
        await reqPromise(contactStore.delete(id));
        for (const m of targetMsgs) {
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(msgStore.delete(m.id));
        }
        if (allConflicts.length > 0) {
          const remainingConflicts = allConflicts.filter((c) => c.contactId !== id && c.origContactId !== id);
          if (remainingConflicts.length !== allConflicts.length) {
            assertSessionOrAbort(tx, expectedSessionToken);
            await reqPromise(metaStore.put(remainingConflicts, MESSAGES_CONFLICTS_META_KEY));
          }
        }
        if (clockEntry) {
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(metaStore.put(String(clockEntry.value ?? ""), `setting:${String(clockEntry.key ?? "")}`));
        }
        if (tombstoneEntry) {
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(
            metaStore.put(String(tombstoneEntry.value ?? ""), `setting:${String(tombstoneEntry.key ?? "")}`),
          );
        }
        return { deleted: true, reason: null } as ContactDeleteResult;
      });
      return out as unknown as T;
    }
    case "messages_list": {
      const contactId = args.contactId == null ? null : Number(args.contactId);
      if (contactId !== null && Number.isNaN(contactId)) {
        return [] as unknown as T;
      }
      const rows = await runTx([STORE_MESSAGES], "readonly", (tx) => {
        const store = tx.objectStore(STORE_MESSAGES);
        return contactId === null
          ? readUnassignedMessages(store)
          : readMessagesByIndexOrAll(store, "by_contact", contactId);
      });
      const filtered = rows
        .filter((m) => (contactId === null ? m.contactId == null && m.groupId == null : m.contactId === contactId))
        .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
        .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      return filtered as unknown as T;
    }
    case "messages_list_page": {
      const contactId = args.contactId == null ? null : Number(args.contactId);
      const scope =
        contactId === null
          ? ({ kind: "unassigned" } as const)
          : Number.isNaN(contactId)
            ? ({ kind: "empty" } as const)
            : ({ kind: "contact", contactId } as const);
      return (await executeMessagePageQuery(scope, args)) as unknown as T;
    }
    case "messages_list_by_group": {
      const groupId = String(args.groupId ?? "");
      const rows = await runTx([STORE_MESSAGES], "readonly", (tx) =>
        readMessagesByIndexOrAll(tx.objectStore(STORE_MESSAGES), "by_group", groupId),
      );
      const filtered = rows
        .filter((m) => m.groupId === groupId)
        .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
        .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      return filtered as unknown as T;
    }
    case "messages_list_by_group_page": {
      const groupId = String(args.groupId ?? "");
      return (await executeMessagePageQuery({ kind: "group", groupId }, args)) as unknown as T;
    }
    case "message_add":
    case "message_add_if_absent": {
      const raw = { ...(args.message as Record<string, unknown>) };
      delete raw.id;
      const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
      raw.msgId = trimmedMsgId;
      const addContract = validateMessageAddContract({
        direction: raw.direction,
        channel: raw.channel,
        status: raw.status,
        endpointId: raw.endpointId,
      });
      if (!addContract.ok) {
        throw new Error(addContract.message);
      }
      const normChannel = addContract.channel;
      const normEndpointId = addContract.endpointId;
      raw.direction = addContract.direction;
      raw.status = addContract.status;
      raw.channel = normChannel;
      raw.endpointId = normEndpointId;
      const candidate = raw as Omit<Message, "id">;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      const requireOwnerExists = args.requireOwnerExists === true;
      assertActiveWriteSession(expectedSessionToken);
      const txStores = requireOwnerExists
        ? [STORE_META, STORE_CONTACTS, STORE_GROUPS, STORE_MESSAGES]
        : [STORE_META, STORE_MESSAGES];
      const outcome = await runTx(txStores, "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        if (requireOwnerExists) {
          if (candidate.contactId !== null && candidate.contactId !== undefined) {
            const cRow = await reqPromise<Contact | undefined>(tx.objectStore(STORE_CONTACTS).get(candidate.contactId));
            assertSessionOrAbort(tx, expectedSessionToken);
            if (!cRow) throw new Error("目标联系人已不存在，已拒绝写入孤儿消息");
          }
          if (candidate.groupId !== null && candidate.groupId !== undefined) {
            const gRow = await reqPromise<Group | undefined>(tx.objectStore(STORE_GROUPS).get(candidate.groupId));
            assertSessionOrAbort(tx, expectedSessionToken);
            if (!gRow) throw new Error("目标群组已不存在，已拒绝写入孤儿消息");
          }
        }
        const metaStore = tx.objectStore(STORE_META);
        const store = tx.objectStore(STORE_MESSAGES);
        if (trimmedMsgId) {
          const existing = await findExistingMessageForDedup(
            tx,
            metaStore,
            store,
            candidate,
            trimmedMsgId,
            expectedSessionToken,
          );
          if (existing) {
            return {
              message: {
                ...existing,
                channel: existing.channel ?? null,
                endpointId: existing.endpointId ?? null,
              },
              inserted: false,
            };
          }
        }
        assertSessionOrAbort(tx, expectedSessionToken);
        const key = await reqPromise<IDBValidKey>(store.add(raw));
        // add 请求成功时事务仍可回滚，锁屏期间已撤销的令牌不得提交。
        assertSessionOrAbort(tx, expectedSessionToken);
        const saved = {
          ...candidate,
          id: Number(key),
          channel: normChannel,
          endpointId: normEndpointId,
        } as Message;
        return { message: saved, inserted: true };
      });
      return (cmd === "message_add_if_absent" ? outcome : outcome.message) as unknown as T;
    }
    case "message_replace": {
      const oldId = Number(args.oldId);
      const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
      const expectedSenderFpr =
        typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
      const allowedCheck = validateAllowedOldStatuses(args.allowedStatuses);
      if (!allowedCheck.ok) {
        throw new Error("无效的替换允许状态");
      }
      const allowedStatuses = allowedCheck.statuses;
      const raw = { ...(args.replacement as Record<string, unknown>) };
      delete raw.id;
      const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
      raw.msgId = trimmedMsgId;
      const chCheck = normalizeMessageChannelStrict(raw.channel);
      if (!chCheck.ok) {
        return { replaced: false, message: null, reason: chCheck.reason } as unknown as T;
      }
      const normNewChannel = chCheck.channel;
      const newEpCheck = normalizeMessageEndpointIdStrict(raw.endpointId);
      if (!newEpCheck.ok) {
        throw new Error(`无效的 endpointId 类型: ${typeof raw.endpointId}`);
      }
      const normNewEndpointId = newEpCheck.endpointId;
      raw.channel = normNewChannel;
      raw.endpointId = normNewEndpointId;
      const candidate = raw as Omit<Message, "id">;
      if (candidate.direction !== "out") {
        throw new Error("仅允许替换本机出站消息");
      }
      if (candidate.status !== "sending" && candidate.status !== "local") {
        throw new Error("替换目标状态仅允许 sending 或 local");
      }
      if (!expectedMsgId) {
        throw new Error("缺少原消息 msgId 校验条件");
      }
      if (!expectedSenderFpr) {
        throw new Error("缺少原消息发件人校验条件");
      }
      if (!trimmedMsgId) {
        throw new Error("替换消息缺少有效的 msgId");
      }
      if (trimmedMsgId === expectedMsgId) {
        throw new Error("替换消息不得复用原 msgId");
      }
      const normNewSender = typeof candidate.senderFpr === "string" ? candidate.senderFpr.trim().toLowerCase() : "";
      if (!normNewSender) {
        throw new Error("替换消息缺少发件人指纹");
      }
      if (normNewChannel !== "room" && normNewEndpointId !== null) {
        throw new Error("非独立房间消息不得携带 endpointId");
      }
      const pairCheck = validateReplacementChannelStatusPair(normNewChannel, candidate.status);
      if (!pairCheck.ok) {
        return { replaced: false, message: null, reason: pairCheck.reason } as unknown as T;
      }
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      // Section 3: 破坏性替换强制要求活跃写会话令牌（对齐原生 check_required_native_session_guard）
      assertRequiredWriteSession(expectedSessionToken);
      // R4-5: 无条件强制校验所属联系人/群组存在
      const txStores = [STORE_META, STORE_CONTACTS, STORE_GROUPS, STORE_MESSAGES];
      try {
        const result = await runTx(txStores, "readwrite", async (tx) => {
          await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
          assertSessionOrAbort(tx, expectedSessionToken);
          const store = tx.objectStore(STORE_MESSAGES);
          const existing = await reqPromise<Message | undefined>(store.get(oldId));
          assertSessionOrAbort(tx, expectedSessionToken);
          if (!existing) {
            return { replaced: false, message: null, reason: "not_found" };
          }
          if (
            existing.direction !== "out" ||
            (existing.contactId ?? null) !== (candidate.contactId ?? null) ||
            (existing.groupId ?? null) !== (candidate.groupId ?? null)
          ) {
            return { replaced: false, message: null, reason: "conv_mismatch" };
          }
          if ((existing.msgId ?? "").trim() !== expectedMsgId) {
            return { replaced: false, message: null, reason: "msg_id_mismatch" };
          }
          if ((existing.msgId ?? "").trim() === trimmedMsgId) {
            return { replaced: false, message: null, reason: "same_msg_id" };
          }
          const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
          if (!existingSender) {
            return { replaced: false, message: null, reason: "old_sender_missing" };
          }
          if (existingSender !== expectedSenderFpr) {
            return { replaced: false, message: null, reason: "sender_mismatch" };
          }
          if (normNewSender !== existingSender) {
            return { replaced: false, message: null, reason: "replacement_sender_mismatch" };
          }
          if (!allowedStatuses.includes(existing.status)) {
            return { replaced: false, message: null, reason: "status_mismatch" };
          }
          const existingChannel =
            typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
          const existingEndpointId =
            typeof existing.endpointId === "string" && existing.endpointId.trim() ? existing.endpointId.trim() : null;
          if (existingChannel !== null && normNewChannel !== existingChannel) {
            return { replaced: false, message: null, reason: "channel_mismatch" };
          }
          if (existingEndpointId !== null) {
            if (normNewChannel !== "room") {
              return { replaced: false, message: null, reason: "channel_mismatch" };
            }
            if (normNewEndpointId !== existingEndpointId) {
              return { replaced: false, message: null, reason: "endpoint_mismatch" };
            }
          }
          if (
            (candidate.contactId === null || candidate.contactId === undefined) &&
            (candidate.groupId === null || candidate.groupId === undefined)
          ) {
            return { replaced: false, message: null, reason: "owner_missing" };
          }
          if (candidate.contactId !== null && candidate.contactId !== undefined) {
            const cRow = await reqPromise<Contact | undefined>(tx.objectStore(STORE_CONTACTS).get(candidate.contactId));
            assertSessionOrAbort(tx, expectedSessionToken);
            if (!cRow) return { replaced: false, message: null, reason: "owner_missing" };
          }
          if (candidate.groupId !== null && candidate.groupId !== undefined) {
            const gRow = await reqPromise<Group | undefined>(tx.objectStore(STORE_GROUPS).get(candidate.groupId));
            assertSessionOrAbort(tx, expectedSessionToken);
            if (!gRow) return { replaced: false, message: null, reason: "owner_missing" };
          }
          const dup = await findExistingMessageForDedup(
            tx,
            tx.objectStore(STORE_META),
            store,
            candidate,
            trimmedMsgId,
            expectedSessionToken,
          );
          if (dup && dup.id !== oldId) {
            return { replaced: false, message: null, reason: "duplicate_msg_id" };
          }
          assertSessionOrAbort(tx, expectedSessionToken);
          await reqPromise(store.delete(oldId));
          assertSessionOrAbort(tx, expectedSessionToken);
          const key = await reqPromise<IDBValidKey>(store.add(raw));
          assertSessionOrAbort(tx, expectedSessionToken);
          const saved = {
            ...candidate,
            id: Number(key),
            channel: normNewChannel,
            endpointId: normNewEndpointId,
          } as Message;
          return { replaced: true, message: saved, reason: null };
        });
        return result as unknown as T;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes("WORKSPACE_EPOCH_MISMATCH") || msg.includes("会话已锁定") || msg.includes("写会话令牌")) {
          throw err;
        }
        throw new Error(`${REPLACE_ROLLED_BACK_PREFIX} ${msg}`);
      }
    }
    case "message_set_status": {
      const id = Number(args.id);
      if (!isValidMessageStatus(args.status)) {
        throw new Error(`无效的消息状态: ${String(args.status)}`);
      }
      const status = args.status;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      const statusRes = await runTx([STORE_META, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_MESSAGES);
        const existing = await reqPromise<Message | undefined>(store.get(id));
        assertSessionOrAbort(tx, expectedSessionToken);
        if (!existing) {
          return { updated: false, currentStatus: null, reason: "not_found" };
        }
        // R5-5 & R6-10: 事务内严格单调状态守卫（共用集中式 isOutgoingStatusDowngrade）
        if (existing.direction === "out" && isOutgoingStatusDowngrade(existing.status, status)) {
          return { updated: false, currentStatus: existing.status, reason: "monotonic_rejected" };
        }
        if (existing.status === status) {
          return { updated: true, currentStatus: existing.status, reason: null };
        }
        await reqPromise(store.put({ ...existing, status }));
        assertSessionOrAbort(tx, expectedSessionToken);
        return { updated: true, currentStatus: status, reason: null };
      });
      return statusRes as unknown as T;
    }
    case "message_update_body": {
      const id = Number(args.id);
      const body = String(args.body ?? "");
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      await runTx([STORE_META, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        const store = tx.objectStore(STORE_MESSAGES);
        const existing = await reqPromise<Message | undefined>(store.get(id));
        if (existing) {
          await reqPromise(store.put({ ...existing, body }));
        }
      });
      return null as unknown as T;
    }
    case "message_delete": {
      const id = Number(args.id);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_MESSAGES).delete(id));
      });
      return null as unknown as T;
    }
    case "message_delete_conditional": {
      const id = Number(args.id);
      const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
      const expectedSenderFpr =
        typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
      const allowedDelCheck = validateAllowedOldStatuses(args.allowedStatuses);
      if (!expectedMsgId) throw new Error("缺少原消息 msgId 校验条件");
      if (!expectedSenderFpr) throw new Error("缺少原消息发件人校验条件");
      if (!allowedDelCheck.ok) {
        throw new Error("无效的条件删除允许状态");
      }
      const allowedStatuses = allowedDelCheck.statuses;
      const expectedContactId =
        args.expectedContactId === null || args.expectedContactId === undefined ? null : Number(args.expectedContactId);
      const expectedGroupId =
        typeof args.expectedGroupId === "string" && args.expectedGroupId.trim() ? args.expectedGroupId : null;
      const expectedChCheck = normalizeMessageChannelStrict(args.expectedChannel);
      if (!expectedChCheck.ok) {
        return { deleted: false, reason: expectedChCheck.reason } as unknown as T;
      }
      const expectedChannel = expectedChCheck.channel;
      const expectedEpCheck = normalizeMessageEndpointIdStrict(args.expectedEndpointId);
      if (!expectedEpCheck.ok) {
        throw new Error(`无效的 expectedEndpointId 类型: ${typeof args.expectedEndpointId}`);
      }
      const expectedEndpointId = expectedEpCheck.endpointId;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertRequiredWriteSession(expectedSessionToken);
      const delRes = await runTx([STORE_META, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_MESSAGES);
        const existing = await reqPromise<Message | undefined>(store.get(id));
        assertSessionOrAbort(tx, expectedSessionToken);
        if (!existing) return { deleted: false, reason: "not_found" };
        if (
          existing.direction !== "out" ||
          (existing.contactId ?? null) !== expectedContactId ||
          (existing.groupId ?? null) !== expectedGroupId
        ) {
          return { deleted: false, reason: "conv_mismatch" };
        }
        if ((existing.msgId ?? "").trim() !== expectedMsgId) {
          return { deleted: false, reason: "msg_id_mismatch" };
        }
        const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
        if (!existingSender) return { deleted: false, reason: "old_sender_missing" };
        if (existingSender !== expectedSenderFpr) return { deleted: false, reason: "sender_mismatch" };
        if (!allowedStatuses.includes(existing.status)) return { deleted: false, reason: "status_mismatch" };
        const existingChannel =
          typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
        const existingEndpointId =
          typeof existing.endpointId === "string" && existing.endpointId.trim() ? existing.endpointId.trim() : null;
        if (existingChannel !== expectedChannel) return { deleted: false, reason: "channel_mismatch" };
        if (existingEndpointId !== expectedEndpointId) return { deleted: false, reason: "endpoint_mismatch" };
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(store.delete(id));
        assertSessionOrAbort(tx, expectedSessionToken);
        return { deleted: true, reason: null };
      });
      return delRes as unknown as T;
    }
    case "message_exists_by_msg_id": {
      const msgId = String(args.msgId ?? "");
      const senderFpr = typeof args.senderFpr === "string" ? args.senderFpr.toLowerCase() : null;
      const groupId = typeof args.groupId === "string" ? args.groupId : null;
      const rows = await runTx([STORE_MESSAGES], "readonly", (tx) =>
        readMessagesByIndexOrAll(tx.objectStore(STORE_MESSAGES), "by_msg_id", msgId),
      );
      const found = rows.some((m) => {
        if (m.msgId !== msgId) return false;
        if (senderFpr && m.senderFpr && m.senderFpr.toLowerCase() !== senderFpr) return false;
        if (groupId && m.groupId && m.groupId !== groupId) return false;
        return true;
      });
      return found as unknown as T;
    }
    case "groups_list": {
      const rows = await runTx([STORE_GROUPS], "readonly", (tx) =>
        reqPromise<Group[]>(tx.objectStore(STORE_GROUPS).getAll()),
      );
      rows.sort((a, b) => a.createdAt - b.createdAt);
      return rows.map((g) => ({ ...g, membershipUnverified: Boolean(g.membershipUnverified) })) as unknown as T;
    }
    case "group_upsert": {
      const g: Group = { ...(args.group as Group), membershipUnverified: Boolean((args.group as Group)?.membershipUnverified) };
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      const renameOnlyIfExists = args.renameOnlyIfExists === true;
      const expectedCurrentName = typeof args.expectedCurrentName === "string" ? args.expectedCurrentName : undefined;
      assertActiveWriteSession(expectedSessionToken);
      const out = await runTx([STORE_META, STORE_GROUPS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const groupStore = tx.objectStore(STORE_GROUPS);
        if (expectedCurrentName !== undefined) {
          const existing = await reqPromise<Group | undefined>(groupStore.get(g.id));
          assertSessionOrAbort(tx, expectedSessionToken);
          if (!existing) return g;
          if (existing.name === expectedCurrentName) {
            const updated: Group = { ...existing, name: g.name };
            await reqPromise(groupStore.put(updated));
            return updated;
          }
          return existing;
        }
        if (renameOnlyIfExists) {
          const existing = await reqPromise<Group | undefined>(groupStore.get(g.id));
          assertSessionOrAbort(tx, expectedSessionToken);
          if (existing) {
            const updated: Group = { ...existing, name: g.name };
            await reqPromise(groupStore.put(updated));
            return updated;
          }
        }
        await reqPromise(groupStore.put(g));
        return g;
      });
      return out as unknown as T;
    }
    case "group_delete": {
      const id = String(args.id ?? "");
      const tombstoneEntry = (args.tombstoneEntry as { key: string; value: string } | null | undefined) ?? null;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      const hasOnlyIfEmpty =
        args.onlyIfEmptyCreatedAt !== undefined ||
        args.onlyIfEmptyCreator !== undefined ||
        args.onlyIfEmptyMaxMembers !== undefined;
      const expCreatedAt = typeof args.onlyIfEmptyCreatedAt === "number" ? args.onlyIfEmptyCreatedAt : null;
      const expCreator = typeof args.onlyIfEmptyCreator === "string" ? args.onlyIfEmptyCreator.trim().toLowerCase() : null;
      const expMaxMembers = typeof args.onlyIfEmptyMaxMembers === "number" ? args.onlyIfEmptyMaxMembers : null;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_GROUPS, STORE_MESSAGES], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        await assertExpectedEpoch(metaStore, expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const groupStore = tx.objectStore(STORE_GROUPS);
        const msgStore = tx.objectStore(STORE_MESSAGES);
        if (hasOnlyIfEmpty) {
          if (expCreatedAt === null || !expCreator || expMaxMembers === null) {
            return;
          }
          const existing = await reqPromise<Group | undefined>(groupStore.get(id));
          assertSessionOrAbort(tx, expectedSessionToken);
          if (!existing) return;
          const members = Array.isArray(existing.members) ? existing.members : [];
          const creatorMatches = (existing.creator ?? "").trim().toLowerCase() === expCreator;
          const membersMatch =
            members.length <= expMaxMembers &&
            members.every((m) => (m ?? "").trim().toLowerCase() === expCreator);
          if (existing.createdAt !== expCreatedAt || !creatorMatches || !membersMatch) {
            return;
          }
          const all = await reqPromise<Message[]>(msgStore.getAll());
          assertSessionOrAbort(tx, expectedSessionToken);
          if (all.some((m) => m.groupId === id)) {
            return;
          }
          if (tombstoneEntry && typeof tombstoneEntry.key === "string" && tombstoneEntry.key) {
            await reqPromise(metaStore.put(tombstoneEntry.value, `setting:${tombstoneEntry.key}`));
          }
          await reqPromise(groupStore.delete(id));
          return;
        }
        if (tombstoneEntry && typeof tombstoneEntry.key === "string" && tombstoneEntry.key) {
          await reqPromise(metaStore.put(tombstoneEntry.value, `setting:${tombstoneEntry.key}`));
        }
        const all = await reqPromise<Message[]>(msgStore.getAll());
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(groupStore.delete(id));
        for (const m of all) {
          if (m.groupId === id) {
            assertSessionOrAbort(tx, expectedSessionToken);
            await reqPromise(msgStore.delete(m.id));
          }
        }
      });
      return null as unknown as T;
    }
    case "partial_list": {
      const rows = await runTx([STORE_PARTIALS], "readonly", (tx) =>
        reqPromise<PartialMessage[]>(tx.objectStore(STORE_PARTIALS).getAll()),
      );
      return rows as unknown as T;
    }
    case "partial_upsert": {
      const p = { ...(args.partial as PartialMessage) };
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_PARTIALS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_PARTIALS).put(p));
      });
      return null as unknown as T;
    }
    case "partial_delete": {
      const msgId = String(args.msgId ?? "");
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_PARTIALS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_PARTIALS).delete(msgId));
      });
      return null as unknown as T;
    }
    case "file_transfer_list": {
      const rows = await runTx([STORE_FILE_TRANSFERS], "readonly", (tx) =>
        reqPromise<PersistedFileTransfer[]>(tx.objectStore(STORE_FILE_TRANSFERS).getAll()),
      );
      rows.sort((a, b) => a.updatedAt - b.updatedAt);
      return rows as unknown as T;
    }
    case "file_transfer_upsert": {
      const rec = { ...(args.transfer as PersistedFileTransfer) };
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_FILE_TRANSFERS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_FILE_TRANSFERS).put(rec));
      });
      return null as unknown as T;
    }
    case "file_transfer_delete": {
      const storageId = String(args.storageId ?? "");
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_FILE_TRANSFERS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_FILE_TRANSFERS).delete(storageId));
      });
      return null as unknown as T;
    }
    case "settings_get": {
      const key = `setting:${String(args.key ?? "")}`;
      const val = await runTx([STORE_META], "readonly", (tx) =>
        reqPromise<string | undefined>(tx.objectStore(STORE_META).get(key)),
      );
      return (val ?? null) as unknown as T;
    }
    case "settings_set": {
      const key = `setting:${String(args.key ?? "")}`;
      const value = String(args.value ?? "");
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        await assertExpectedEpoch(metaStore, expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(metaStore.put(value, key));
      });
      return null as unknown as T;
    }
    case "settings_batch_set_guarded": {
      const entries = Array.isArray(args.entries) ? (args.entries as SettingEntry[]) : [];
      const expectedEpoch = String(args.expectedEpoch ?? "");
      const advanceEpoch = Boolean(args.advanceEpoch);
      const out = await runTx([STORE_META, STORE_GATE], "readwrite", async (tx) => {
        const metaStore = tx.objectStore(STORE_META);
        const gateStore = tx.objectStore(STORE_GATE);
        const existing = await reqPromise<Identity | undefined>(metaStore.get("identity"));
        if (!existing) throw new WorkspaceEpochMismatchError("当前身份不存在，无法更新安全配置");
        const curEpoch = await assertExpectedEpoch(metaStore, expectedEpoch || undefined);
        if (!expectedEpoch || curEpoch !== expectedEpoch) {
          throw new WorkspaceEpochMismatchError();
        }
        for (const item of entries) {
          await reqPromise(metaStore.put(String(item.value ?? ""), `setting:${String(item.key ?? "")}`));
        }
        let nextEpoch = curEpoch;
        if (advanceEpoch) {
          nextEpoch = nextEpochToken(curEpoch);
          await reqPromise(metaStore.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
          await writeGateMeta(gateStore, {
            exists: true,
            hasPassphrase: !!existing.hasPassphrase,
            workspaceEpoch: nextEpoch,
          });
        }
        return { workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "wipe_all":
    case "secure_shred_all": {
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      await runTx(ALL_STORES, "readwrite", async (tx) => {
        if (expectedEpoch === "__EMPTY__") {
          const existing = await reqPromise<Identity | undefined>(tx.objectStore(STORE_META).get("identity"));
          if (existing) {
            throw new WorkspaceEpochMismatchError("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，已中止空工作区清理重试");
          }
        } else if (expectedEpoch !== undefined && expectedEpoch !== "") {
          await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        }
        await Promise.all([
          reqPromise(tx.objectStore(STORE_META).clear()),
          reqPromise(tx.objectStore(STORE_GATE).clear()),
          reqPromise(tx.objectStore(STORE_CONTACTS).clear()),
          reqPromise(tx.objectStore(STORE_GROUPS).clear()),
          reqPromise(tx.objectStore(STORE_MESSAGES).clear()),
          reqPromise(tx.objectStore(STORE_PARTIALS).clear()),
          reqPromise(tx.objectStore(STORE_ATTACHMENTS).clear()),
          reqPromise(tx.objectStore(STORE_ATTACHMENT_CHUNKS).clear()),
          reqPromise(tx.objectStore(STORE_FILE_TRANSFERS).clear()),
        ]);
      });
      return null as unknown as T;
    }
    case "attachment_put_chunk": {
      const fid = validateFileId(args.fileId);
      const index = Number(args.index);
      if (!Number.isInteger(index) || index < 0) throw new Error("无效的分片序号");
      const bytes = b64ToBytes(String(args.dataB64 ?? ""));
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_ATTACHMENT_CHUNKS).put(bytes, `${fid}:${index}`));
      });
      return null as unknown as T;
    }
    case "attachment_assemble": {
      const fid = validateFileId(args.fileId);
      const totalChunks = Number(args.totalChunks);
      if (!Number.isInteger(totalChunks) || totalChunks <= 0) throw new Error("无效的分片总数");
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      const totalSize = await runTx([STORE_META, STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const attStore = tx.objectStore(STORE_ATTACHMENTS);
        const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
        const chunkSizes: number[] = [];
        let sum = 0;
        let missing = false;
        for (let i = 0; i < totalChunks; i++) {
          const part = await reqPromise<Uint8Array | undefined>(chunkStore.get(`${fid}:${i}`));
          if (!part) {
            missing = true;
            break;
          }
          const len = part.byteLength;
          chunkSizes.push(len);
          sum += len;
        }
        if (missing) {
          // P0-10: 幂等恢复已组装未校验记录
          const existing = await reqPromise<WebAttachmentMeta | undefined>(attStore.get(fid));
          if (existing && existing.verified === false && existing.totalChunks === totalChunks) {
            return existing.size;
          }
          throw new Error("缺少附件分片");
        }
        assertSessionOrAbort(tx, expectedSessionToken);
        const meta: WebAttachmentMeta = {
          fileId: fid,
          totalChunks,
          chunkSizes,
          chunkPrefixSums: buildPrefixSums(chunkSizes),
          size: sum,
          verified: false,
          createdAt: Date.now(),
        };
        await reqPromise(attStore.put(meta));
        return sum;
      });
      return totalSize as unknown as T;
    }
    case "attachment_mark_verified": {
      const fid = validateFileId(args.fileId);
      const vmeta = (args.meta ?? {}) as AttachmentVerifiedMeta;
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_ATTACHMENTS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_ATTACHMENTS);
        const meta = await reqPromise<WebAttachmentMeta | undefined>(store.get(fid));
        if (!meta) throw new Error("附件尚未组装完成，无法标记已校验");
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(
          store.put({
            ...meta,
            verified: true,
            ...(vmeta.format ? { format: vmeta.format } : {}),
            ...(typeof vmeta.plainSize === "number" ? { plainSize: vmeta.plainSize } : {}),
            ...(typeof vmeta.sha256 === "string" ? { sha256: vmeta.sha256 } : {}),
          }),
        );
      });
      return null as unknown as T;
    }
    case "attachment_cleanup_unverified": {
      // NEW-P0-01 & NEW9-P1-01：绝不删除 verified === undefined 的 v26.12.15 历史完整附件或 verified === true 的已校验副本；
      // 仅在校验持久 workspaceEpoch 一致后，清理不在保留列表里的显式 verified === false 半成品与未组装孤立分片
      const keep = new Set<string>(Array.isArray(args.keepStorageIds) ? (args.keepStorageIds as string[]) : []);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const removed = await runTx([STORE_META, STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        const attStore = tx.objectStore(STORE_ATTACHMENTS);
        const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
        const metas = await reqPromise<WebAttachmentMeta[]>(attStore.getAll());
        const keepAll = new Set<string>(keep);
        let count = 0;
        for (const m of metas) {
          if (m.verified !== false) {
            // true（新版已校验）与 undefined（v26.12.15 旧版完整附件）一律保留
            keepAll.add(m.fileId);
          } else if (!keep.has(m.fileId)) {
            await reqPromise(attStore.delete(m.fileId));
            await deleteChunksByPrefix(chunkStore, m.fileId);
            count += 1;
          }
        }
        // 清理没有 meta 也没有在活跃/保留列表里的孤立分片
        const keys = await reqPromise<IDBValidKey[]>(chunkStore.getAllKeys());
        const orphanFids = new Set<string>();
        for (const k of keys) {
          if (typeof k !== "string") continue;
          const colon = k.indexOf(":");
          if (colon <= 0) continue;
          const fid = k.slice(0, colon);
          if (!keepAll.has(fid)) orphanFids.add(fid);
        }
        for (const fid of orphanFids) {
          await deleteChunksByPrefix(chunkStore, fid);
          count += 1;
        }
        return count;
      });
      return removed as unknown as T;
    }
    case "attachment_info": {
      const fid = validateFileId(args.fileId);
      const meta = await runTx([STORE_ATTACHMENTS], "readonly", (tx) =>
        reqPromise<WebAttachmentMeta | undefined>(tx.objectStore(STORE_ATTACHMENTS).get(fid)),
      );
      if (!meta) {
        return { exists: false, size: 0, verified: false } as AttachmentInfo as unknown as T;
      }
      const isLegacy = meta.verified === undefined;
      const out: AttachmentInfo = {
        exists: true,
        size: meta.size,
        verified: meta.verified !== false,
        legacy: isLegacy,
        format: meta.format ?? (isLegacy ? "plain" : undefined),
        plainSize: meta.plainSize,
        sha256: meta.sha256,
        totalChunks: meta.totalChunks,
      };
      return out as unknown as T;
    }
    case "attachment_read_chunk": {
      const fid = validateFileId(args.fileId);
      const offset = Math.max(0, Number(args.offset ?? 0));
      const length = Math.min(1_048_576, Math.max(1, Number(args.length ?? 262_144)));
      const result = await runTx([STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readonly", async (tx) => {
        const meta = await reqPromise<WebAttachmentMeta | undefined>(tx.objectStore(STORE_ATTACHMENTS).get(fid));
        if (!meta) throw new Error("附件文件不存在或已被清理");
        if (offset >= meta.size) {
          return { dataB64: "", totalSize: meta.size, eof: true };
        }
        const prefixSums =
          meta.chunkPrefixSums?.length === meta.totalChunks + 1
            ? meta.chunkPrefixSums
            : buildPrefixSums(meta.chunkSizes);
        const want = Math.min(length, meta.size - offset);
        const out = new Uint8Array(want);
        const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
        let written = 0;
        const startIdx = findChunkIndex(prefixSums, offset);
        for (let i = startIdx; i < meta.totalChunks && written < want; i++) {
          const cursor = prefixSums[i];
          const sz = meta.chunkSizes[i] ?? 0;
          const chunkEnd = cursor + sz;
          if (cursor >= offset + want) break;
          if (chunkEnd > offset) {
            const part = await reqPromise<Uint8Array | undefined>(chunkStore.get(`${fid}:${i}`));
            if (!part) throw new Error(`附件分片 #${i} 丢失`);
            const startInChunk = Math.max(0, offset - cursor);
            const endInChunk = Math.min(sz, offset + want - cursor);
            out.set(part.subarray(startInChunk, endInChunk), written);
            written += endInChunk - startInChunk;
          }
        }
        return {
          dataB64: bytesToB64(out.subarray(0, written)),
          totalSize: meta.size,
          eof: offset + written >= meta.size,
        };
      });
      return result as unknown as T;
    }
    case "attachment_delete": {
      const fid = validateFileId(args.fileId);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_ATTACHMENTS).delete(fid));
        assertSessionOrAbort(tx, expectedSessionToken);
        // P1-07: 直接按前缀范围删除该 fileId 的全部分片，即便未曾组装（meta 不存在）也能彻底清理
        await deleteChunksByPrefix(tx.objectStore(STORE_ATTACHMENT_CHUNKS), fid);
      });
      return null as unknown as T;
    }
    case "attachment_save_to_path":
    case "write_text_file":
    case "export_stream_open":
    case "export_stream_write":
    case "export_stream_finish":
    case "export_stream_abort":
      throw new Error("Web 环境请通过浏览器下载导出文件");
    default:
      throw new Error(`未知 Web 存储命令: ${cmd}`);
  }
}

/** 仅在 Web/PWA 环境按需构造附件 Blob（供预览与下载；传入 decryptChunk 时支持静态加密解密） */
export async function getWebAttachmentBlob(
  fileId: string,
  mime = "application/octet-stream",
  decryptChunk?: (stored: Uint8Array, idx: number, meta: WebAttachmentMeta) => Uint8Array,
): Promise<Blob | null> {
  const fid = validateFileId(fileId);
  return runTx([STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readonly", async (tx) => {
    const meta = await reqPromise<WebAttachmentMeta | undefined>(tx.objectStore(STORE_ATTACHMENTS).get(fid));
    if (!meta) return null;
    const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
    const parts: BlobPart[] = [];
    for (let i = 0; i < meta.totalChunks; i++) {
      const part = await reqPromise<Uint8Array | undefined>(chunkStore.get(`${fid}:${i}`));
      if (!part) throw new Error(`附件分片 #${i} 丢失`);
      const plain = decryptChunk ? decryptChunk(part, i, meta) : part;
      parts.push(plain as unknown as BlobPart);
    }
    return new Blob(parts, { type: mime || "application/octet-stream" });
  });
}

/** 流式遍历 Web 附件各分片（单次读取元数据，避免验证/导出期间重复克隆全长数组，P0-09, P2-07） */
export async function iterateWebAttachmentChunks(
  fileId: string,
  onChunk: (
    stored: Uint8Array,
    idx: number,
    totalChunks: number,
    meta: { format?: "pga2" | "pga1" | "plain"; plainSize?: number; sha256?: string; verified?: boolean },
  ) => Promise<void>,
): Promise<boolean> {
  const fid = validateFileId(fileId);
  const meta = await runTx([STORE_ATTACHMENTS], "readonly", (tx) =>
    reqPromise<WebAttachmentMeta | undefined>(tx.objectStore(STORE_ATTACHMENTS).get(fid)),
  );
  if (!meta) return false;
  const metaSummary = {
    format: meta.format ?? (meta.verified === undefined ? ("plain" as const) : undefined),
    plainSize: meta.plainSize,
    sha256: meta.sha256,
    verified: meta.verified,
  };
  for (let i = 0; i < meta.totalChunks; i++) {
    const part = await runTx([STORE_ATTACHMENT_CHUNKS], "readonly", (tx) =>
      reqPromise<Uint8Array | undefined>(tx.objectStore(STORE_ATTACHMENT_CHUNKS).get(`${fid}:${i}`)),
    );
    if (!part) throw new Error(`附件分片 #${i} 丢失`);
    await onChunk(part, i, meta.totalChunks, metaSummary);
  }
  return true;
}
