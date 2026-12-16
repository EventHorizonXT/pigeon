// Web / PWA / 鸿蒙浏览器持久化存储（基于 IndexedDB v3）
// 每次写入均等待事务 oncomplete，严禁静默吞掉落盘失败；初始状态为空，无任何硬编码演示私钥。
import type { Contact, Group, Identity, Message, PartialMessage, PersistedFileTransfer } from "./types";

const DB_NAME = "pigeon-secure-db-v1";
const DB_VERSION = 3;

const STORE_META = "meta";
const STORE_CONTACTS = "contacts";
const STORE_GROUPS = "groups";
const STORE_MESSAGES = "messages";
const STORE_PARTIALS = "partials";
const STORE_ATTACHMENTS = "attachments";
const STORE_ATTACHMENT_CHUNKS = "attachment_chunks";
const STORE_FILE_TRANSFERS = "file_transfers";

const WORKSPACE_EPOCH_META_KEY = "setting:workspace_epoch_v1";
const FAILED_UNLOCK_COUNT_META_KEY = "setting:failed_unlock_count";

interface WebAttachmentMeta {
  fileId: string;
  totalChunks: number;
  chunkSizes: number[];
  /** 前缀和（长度 totalChunks + 1），用于 O(log N) 二分定位切片（P2-07） */
  chunkPrefixSums?: number[];
  size: number;
  verified?: boolean;
  createdAt: number;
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

function openDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === "undefined") {
    return Promise.reject(new Error("当前浏览器环境不支持 IndexedDB，无法持久化保存密钥与消息"));
  }
  if (!dbPromise) {
    dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_META)) {
          db.createObjectStore(STORE_META);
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
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        dbPromise = null;
        reject(req.error ?? new Error("无法打开本地 IndexedDB 数据库"));
      };
    });
  }
  return dbPromise;
}

/** 关闭并重置连接句柄（仅测试用） */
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

export async function webDbInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  switch (cmd) {
    case "identity_gate_status": {
      const res = await runTx([STORE_META], "readonly", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const [id, epoch] = await Promise.all([
          reqPromise<Identity | undefined>(store.get("identity")),
          reqPromise<string | undefined>(store.get(WORKSPACE_EPOCH_META_KEY)),
        ]);
        return {
          exists: !!id,
          hasPassphrase: !!id?.hasPassphrase,
          workspaceEpoch: epoch ?? "",
        };
      });
      return res as unknown as T;
    }
    case "identity_get": {
      const val = await runTx([STORE_META], "readonly", (tx) =>
        reqPromise<Identity | undefined>(tx.objectStore(STORE_META).get("identity")),
      );
      return (val ?? null) as unknown as T;
    }
    case "identity_save": {
      const id = { ...(args.identity as Identity) };
      await runTx([STORE_META], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const prev = await reqPromise<Identity | undefined>(store.get("identity"));
        if (prev?.pqKeys && !id.pqKeys) {
          throw new Error("拒绝清除已有抗量子密钥环（pqKeys 不能为空）");
        }
        const prevEpoch = await reqPromise<string | undefined>(store.get(WORKSPACE_EPOCH_META_KEY));
        await reqPromise(store.put(id, "identity"));
        await reqPromise(store.put(nextEpochToken(prevEpoch), WORKSPACE_EPOCH_META_KEY));
      });
      return id as unknown as T;
    }
    case "identity_create_if_empty": {
      const id = { ...(args.identity as Identity) };
      const out = await runTx([STORE_META], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const existing = await reqPromise<Identity | undefined>(store.get("identity"));
        if (existing) {
          throw new Error("本机已存在身份，已阻止覆盖。如需替换请先显式清空原数据。");
        }
        const prevEpoch = await reqPromise<string | undefined>(store.get(WORKSPACE_EPOCH_META_KEY));
        const nextEpoch = nextEpochToken(prevEpoch);
        await reqPromise(store.put(id, "identity"));
        await reqPromise(store.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "identity_update_guarded": {
      const id = { ...(args.identity as Identity) };
      const expectedEpoch = String(args.expectedEpoch ?? "");
      const out = await runTx([STORE_META], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const [existing, curEpoch] = await Promise.all([
          reqPromise<Identity | undefined>(store.get("identity")),
          reqPromise<string | undefined>(store.get(WORKSPACE_EPOCH_META_KEY)),
        ]);
        if (!existing) throw new Error("当前身份不存在或已被清理，无法更新");
        if (expectedEpoch && (curEpoch ?? "") !== expectedEpoch) {
          throw new Error("身份状态已在其他会话中发生变更，本次写入已中止");
        }
        if (existing.pqKeys && !id.pqKeys) {
          throw new Error("拒绝清除已有抗量子密钥环（pqKeys 不能为空）");
        }
        const nextEpoch = nextEpochToken(curEpoch);
        await reqPromise(store.put(id, "identity"));
        await reqPromise(store.put(nextEpoch, WORKSPACE_EPOCH_META_KEY));
        return { identity: id, workspaceEpoch: nextEpoch };
      });
      return out as unknown as T;
    }
    case "failed_unlock_increment": {
      const limit = Number(args.limit ?? 0);
      const out = await runTx([STORE_META], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_META);
        const raw = await reqPromise<string | undefined>(store.get(FAILED_UNLOCK_COUNT_META_KEY));
        const cur = Number.isFinite(Number(raw)) && Number(raw) >= 0 ? Math.floor(Number(raw)) : 0;
        const next = cur + 1;
        await reqPromise(store.put(String(next), FAILED_UNLOCK_COUNT_META_KEY));
        return { count: next, reachedLimit: limit > 0 && next >= limit };
      });
      return out as unknown as T;
    }
    case "failed_unlock_reset": {
      await runTx([STORE_META], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_META).put("0", FAILED_UNLOCK_COUNT_META_KEY));
      });
      return null as unknown as T;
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
      await runTx([STORE_FILE_TRANSFERS], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_FILE_TRANSFERS).put(rec));
      });
      return null as unknown as T;
    }
    case "file_transfer_delete": {
      const storageId = String(args.storageId ?? "");
      await runTx([STORE_FILE_TRANSFERS], "readwrite", async (tx) => {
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
      await runTx([STORE_META], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_META).put(value, key));
      });
      return null as unknown as T;
    }
    case "wipe_all":
    case "secure_shred_all": {
      await runTx(
        [
          STORE_META,
          STORE_CONTACTS,
          STORE_GROUPS,
          STORE_MESSAGES,
          STORE_PARTIALS,
          STORE_ATTACHMENTS,
          STORE_ATTACHMENT_CHUNKS,
          STORE_FILE_TRANSFERS,
        ],
        "readwrite",
        async (tx) => {
          await Promise.all([
            reqPromise(tx.objectStore(STORE_META).clear()),
            reqPromise(tx.objectStore(STORE_CONTACTS).clear()),
            reqPromise(tx.objectStore(STORE_GROUPS).clear()),
            reqPromise(tx.objectStore(STORE_MESSAGES).clear()),
            reqPromise(tx.objectStore(STORE_PARTIALS).clear()),
            reqPromise(tx.objectStore(STORE_ATTACHMENTS).clear()),
            reqPromise(tx.objectStore(STORE_ATTACHMENT_CHUNKS).clear()),
            reqPromise(tx.objectStore(STORE_FILE_TRANSFERS).clear()),
          ]);
        },
      );
      return null as unknown as T;
    }
    case "attachment_put_chunk": {
      const fid = validateFileId(args.fileId);
      const index = Number(args.index);
      if (!Number.isInteger(index) || index < 0) throw new Error("无效的分片序号");
      const bytes = b64ToBytes(String(args.dataB64 ?? ""));
      await runTx([STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_ATTACHMENT_CHUNKS).put(bytes, `${fid}:${index}`));
      });
      return null as unknown as T;
    }
    case "attachment_assemble": {
      const fid = validateFileId(args.fileId);
      const totalChunks = Number(args.totalChunks);
      if (!Number.isInteger(totalChunks) || totalChunks <= 0) throw new Error("无效的分片总数");
      const totalSize = await runTx([STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
        const chunkSizes: number[] = [];
        let sum = 0;
        for (let i = 0; i < totalChunks; i++) {
          const part = await reqPromise<Uint8Array | undefined>(chunkStore.get(`${fid}:${i}`));
          if (!part) throw new Error(`缺少附件分片 #${i}`);
          const len = part.byteLength;
          chunkSizes.push(len);
          sum += len;
        }
        const meta: WebAttachmentMeta = {
          fileId: fid,
          totalChunks,
          chunkSizes,
          chunkPrefixSums: buildPrefixSums(chunkSizes),
          size: sum,
          verified: false,
          createdAt: Date.now(),
        };
        await reqPromise(tx.objectStore(STORE_ATTACHMENTS).put(meta));
        return sum;
      });
      return totalSize as unknown as T;
    }
    case "attachment_mark_verified": {
      const fid = validateFileId(args.fileId);
      await runTx([STORE_ATTACHMENTS], "readwrite", async (tx) => {
        const store = tx.objectStore(STORE_ATTACHMENTS);
        const meta = await reqPromise<WebAttachmentMeta | undefined>(store.get(fid));
        if (!meta) throw new Error("附件尚未组装完成，无法标记已校验");
        await reqPromise(store.put({ ...meta, verified: true }));
      });
      return null as unknown as T;
    }
    case "attachment_cleanup_unverified": {
      const keep = new Set<string>(Array.isArray(args.keepStorageIds) ? (args.keepStorageIds as string[]) : []);
      const removed = await runTx([STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
        const attStore = tx.objectStore(STORE_ATTACHMENTS);
        const chunkStore = tx.objectStore(STORE_ATTACHMENT_CHUNKS);
        const metas = await reqPromise<WebAttachmentMeta[]>(attStore.getAll());
        const keepVerified = new Set<string>(keep);
        let count = 0;
        for (const m of metas) {
          if (m.verified) {
            keepVerified.add(m.fileId);
          } else if (!keep.has(m.fileId)) {
            await reqPromise(attStore.delete(m.fileId));
            await deleteChunksByPrefix(chunkStore, m.fileId);
            count += 1;
          }
        }
        // 清理没有 meta 也没有在活跃列表里的孤立分片
        const keys = await reqPromise<IDBValidKey[]>(chunkStore.getAllKeys());
        const orphanFids = new Set<string>();
        for (const k of keys) {
          if (typeof k !== "string") continue;
          const colon = k.indexOf(":");
          if (colon <= 0) continue;
          const fid = k.slice(0, colon);
          if (!keepVerified.has(fid)) orphanFids.add(fid);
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
      return (meta
        ? { exists: true, size: meta.size, verified: meta.verified !== false }
        : { exists: false, size: 0, verified: false }) as unknown as T;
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
        const prefixSums = meta.chunkPrefixSums?.length === meta.totalChunks + 1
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
      await runTx([STORE_ATTACHMENTS, STORE_ATTACHMENT_CHUNKS], "readwrite", async (tx) => {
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
  decryptChunk?: (stored: Uint8Array, idx: number) => Uint8Array,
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
      const plain = decryptChunk ? decryptChunk(part, i) : part;
      parts.push(plain as unknown as BlobPart);
    }
    return new Blob(parts, { type: mime || "application/octet-stream" });
  });
}

/** 流式遍历 Web 附件各分片（配合 showSaveFilePicker 实现大文件恒定内存落盘，P0-09） */
export async function iterateWebAttachmentChunks(
  fileId: string,
  onChunk: (stored: Uint8Array, idx: number, totalChunks: number) => Promise<void>,
): Promise<boolean> {
  const fid = validateFileId(fileId);
  const meta = await runTx([STORE_ATTACHMENTS], "readonly", (tx) =>
    reqPromise<WebAttachmentMeta | undefined>(tx.objectStore(STORE_ATTACHMENTS).get(fid)),
  );
  if (!meta) return false;
  for (let i = 0; i < meta.totalChunks; i++) {
    const part = await runTx([STORE_ATTACHMENT_CHUNKS], "readonly", (tx) =>
      reqPromise<Uint8Array | undefined>(tx.objectStore(STORE_ATTACHMENT_CHUNKS).get(`${fid}:${i}`)),
    );
    if (!part) throw new Error(`附件分片 #${i} 丢失`);
    await onChunk(part, i, meta.totalChunks);
  }
  return true;
}
