// Web / PWA / 鸿蒙浏览器持久化存储（基于 IndexedDB v4）
// - 独立 gate_meta 仓：锁屏前只读取是否存在与保护状态，绝不将完整私钥读入 JS 内存（P1-01）
// - onblocked 与 onversionchange 协作：旧标签页主动释放句柄，阻塞升级给出可重试提示（NEW-P1-04）
// - 严格代次与原子事务：改密、恢复、抹除、失败计数、受保护写入共用持久 workspaceEpoch（P0-02/03/05/08, NEW-P0-02）
// - 升级安全：保留 v26.12.15 缺少 verified 字段的历史完整附件，绝不误删（NEW-P0-01）
import type {
  AttachmentInfo,
  AttachmentVerifiedMeta,
  Contact,
  Group,
  Identity,
  Message,
  PartialMessage,
  PersistedFileTransfer,
  ReplacementContactInput,
  SettingEntry,
} from "./types";
import { assertActiveWriteSession } from "./sessionFence";
import { FAILED_UNLOCK_COUNT_KEY, FAILED_WIPE_LIMIT_KEY, parseFailedWipeLimit } from "./wipeProtection";

const DB_NAME = "pigeon-secure-db-v1";
const DB_VERSION = 4;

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
  constructor(message = "身份状态已在其他会话中发生变更，本次写入已中止") {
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
const OPEN_BLOCKED_TIMEOUT_MS = 4000;

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") {
    return Promise.reject(new Error("当前浏览器环境不支持 IndexedDB，无法持久化保存密钥与消息"));
  }
  if (!dbPromise) {
    dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      let settled = false;
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(blockedTimer);
        dbPromise = null;
        reject(err);
      };
      const blockedTimer = setTimeout(() => {
        finishReject(new DatabaseUpgradeBlockedError());
      }, OPEN_BLOCKED_TIMEOUT_MS);

      const req = indexedDB.open(DB_NAME, DB_VERSION);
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
        // 旧标签页监听 versionchange，主动关闭句柄让新版本升级立即完成（NEW-P1-04）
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
        resolve(db);
      };
      req.onerror = () => {
        finishReject(req.error ?? new Error("无法打开本地 IndexedDB 数据库"));
      };
    });
  }
  return dbPromise;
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

async function writeGateMeta(gateStore: IDBObjectStore, gate: WebGateMeta): Promise<void> {
  await reqPromise(gateStore.put(gate, GATE_PRIMARY_KEY));
}

export async function webDbInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  switch (cmd) {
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
          throw new WorkspaceEpochMismatchError("工作区代次已变更，替换工作区提交已中止");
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
      const saved = await runTx([STORE_CONTACTS], "readwrite", async (tx) => {
        const key = await reqPromise<IDBValidKey>(tx.objectStore(STORE_CONTACTS).add(raw));
        return { ...(raw as Omit<Contact, "id">), id: Number(key) } as Contact;
      });
      return saved as unknown as T;
    }
    case "contact_update": {
      const c = { ...(args.contact as Contact) };
      await runTx([STORE_CONTACTS], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_CONTACTS).put(c));
      });
      return c as unknown as T;
    }
    case "contact_delete": {
      const id = Number(args.id);
      await runTx([STORE_CONTACTS, STORE_MESSAGES], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_CONTACTS).delete(id));
        const msgStore = tx.objectStore(STORE_MESSAGES);
        const all = await reqPromise<Message[]>(msgStore.getAll());
        for (const m of all) {
          if (m.contactId === id) {
            await reqPromise(msgStore.delete(m.id));
          }
        }
      });
      return null as unknown as T;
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
    case "message_add": {
      const raw = { ...(args.message as Record<string, unknown>) };
      delete raw.id;
      const saved = await runTx([STORE_MESSAGES], "readwrite", async (tx) => {
        const key = await reqPromise<IDBValidKey>(tx.objectStore(STORE_MESSAGES).add(raw));
        return { ...(raw as Omit<Message, "id">), id: Number(key) } as Message;
      });
      return saved as unknown as T;
    }
    case "message_set_status": {
      const id = Number(args.id);
      const status = args.status as Message["status"];
      await runTx([STORE_MESSAGES], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_MESSAGES);
        const existing = await reqPromise<Message | undefined>(store.get(id));
        if (existing) {
          await reqPromise(store.put({ ...existing, status }));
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
      await runTx([STORE_MESSAGES], "readwrite", async (tx) => {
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
      return rows as unknown as T;
    }
    case "group_upsert": {
      const g = { ...(args.group as Group) };
      await runTx([STORE_GROUPS], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_GROUPS).put(g));
      });
      return g as unknown as T;
    }
    case "group_delete": {
      const id = String(args.id ?? "");
      await runTx([STORE_GROUPS, STORE_MESSAGES], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_GROUPS).delete(id));
        const msgStore = tx.objectStore(STORE_MESSAGES);
        const all = await reqPromise<Message[]>(msgStore.getAll());
        for (const m of all) {
          if (m.groupId === id) {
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
      await runTx([STORE_PARTIALS], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_PARTIALS).put(p));
      });
      return null as unknown as T;
    }
    case "partial_delete": {
      const msgId = String(args.msgId ?? "");
      await runTx([STORE_PARTIALS], "readwrite", async (tx) => {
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
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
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
            throw new WorkspaceEpochMismatchError("身份状态已在其他会话中发生变更，已中止空工作区清理重试");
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
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
        const store = tx.objectStore(STORE_ATTACHMENTS);
        const meta = await reqPromise<WebAttachmentMeta | undefined>(store.get(fid));
        if (!meta) throw new Error("附件尚未组装完成，无法标记已校验");
        assertActiveWriteSession(expectedSessionToken);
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
        assertActiveWriteSession(expectedSessionToken);
        await reqPromise(tx.objectStore(STORE_ATTACHMENTS).delete(fid));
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
