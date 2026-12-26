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
import { assertActiveWriteSession } from "./sessionFence";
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
        if (!db.objectStoreNames.contains(STORE_MESSAGES)) {
          const msgStore = db.createObjectStore(STORE_MESSAGES, { keyPath: "id", autoIncrement: true });
          msgStore.createIndex("by_contact", "contactId", { unique: false });
          msgStore.createIndex("by_group", "groupId", { unique: false });
          msgStore.createIndex("by_msg_id", "msgId", { unique: false });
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
      }
    }
    if (msgConflicts.length > 0) {
      await reqPromise(metaStore.put(msgConflicts, MESSAGES_CONFLICTS_META_KEY));
    }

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
      const all = await runTx([STORE_MESSAGES], "readonly", (tx) =>
        reqPromise<Message[]>(tx.objectStore(STORE_MESSAGES).getAll()),
      );
      const filtered = all
        .filter((m) => (contactId === null ? m.contactId == null && m.groupId == null : m.contactId === contactId))
        .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      return filtered as unknown as T;
    }
    case "messages_list_by_group": {
      const groupId = String(args.groupId ?? "");
      const all = await runTx([STORE_MESSAGES], "readonly", (tx) =>
        reqPromise<Message[]>(tx.objectStore(STORE_MESSAGES).getAll()),
      );
      const filtered = all
        .filter((m) => m.groupId === groupId)
        .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      return filtered as unknown as T;
    }
    case "message_add":
    case "message_add_if_absent": {
      const raw = { ...(args.message as Record<string, unknown>) };
      delete raw.id;
      const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
      raw.msgId = trimmedMsgId;
      if (raw.channel === undefined) raw.channel = null;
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
        const store = tx.objectStore(STORE_MESSAGES);
        if (trimmedMsgId) {
          const all = await reqPromise<Message[]>(store.getAll());
          assertSessionOrAbort(tx, expectedSessionToken);
          const existing = all.find((x) => isSameMessageDedupTuple(x, candidate));
          if (existing) {
            return { message: { ...existing, channel: existing.channel ?? null }, inserted: false };
          }
        }
        assertSessionOrAbort(tx, expectedSessionToken);
        const key = await reqPromise<IDBValidKey>(store.add(raw));
        const saved = { ...candidate, id: Number(key), channel: candidate.channel ?? null } as Message;
        return { message: saved, inserted: true };
      });
      return (cmd === "message_add_if_absent" ? outcome : outcome.message) as unknown as T;
    }
    case "message_set_status": {
      const id = Number(args.id);
      const status = args.status as Message["status"];
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      assertActiveWriteSession(expectedSessionToken);
      await runTx([STORE_META, STORE_MESSAGES], "readwrite", async (tx) => {
        await assertExpectedEpoch(tx.objectStore(STORE_META), expectedEpoch);
        assertSessionOrAbort(tx, expectedSessionToken);
        const store = tx.objectStore(STORE_MESSAGES);
        const existing = await reqPromise<Message | undefined>(store.get(id));
        if (existing) {
          // 单调状态守卫：事务内禁止出站 read 回退至任意非 read（含 local），亦禁止 sent 回退至 sending/queued/partial/local
          const isDowngrade =
            existing.direction === "out" &&
            ((existing.status === "read" && status !== "read") ||
              (existing.status === "sent" &&
                (status === "sending" || status === "queued" || status === "partial" || status === "local")));
          if (!isDowngrade) {
            await reqPromise(store.put({ ...existing, status }));
          }
        }
      });
      return null as unknown as T;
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
    case "message_exists_by_msg_id": {
      const msgId = String(args.msgId ?? "");
      const senderFpr = typeof args.senderFpr === "string" ? args.senderFpr.toLowerCase() : null;
      const groupId = typeof args.groupId === "string" ? args.groupId : null;
      const all = await runTx([STORE_MESSAGES], "readonly", (tx) =>
        reqPromise<Message[]>(tx.objectStore(STORE_MESSAGES).getAll()),
      );
      const found = all.some((m) => {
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
