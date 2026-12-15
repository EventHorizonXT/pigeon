// Web / PWA / 鸿蒙浏览器持久化存储（基于 IndexedDB）
// 每次写入均等待事务 oncomplete，严禁静默吞掉落盘失败；初始状态为空，无任何硬编码演示私钥。
import type { Contact, Group, Identity, Message, PartialMessage } from "./types";

const DB_NAME = "pigeon-secure-db-v1";
const DB_VERSION = 1;

const STORE_META = "meta";
const STORE_CONTACTS = "contacts";
const STORE_GROUPS = "groups";
const STORE_MESSAGES = "messages";
const STORE_PARTIALS = "partials";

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
  const result = await fn(tx);
  await done;
  return result;
}

export async function webDbInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  switch (cmd) {
    case "identity_get": {
      const val = await runTx([STORE_META], "readonly", (tx) =>
        reqPromise<Identity | undefined>(tx.objectStore(STORE_META).get("identity")),
      );
      return (val ?? null) as unknown as T;
    }
    case "identity_save": {
      const id = { ...(args.identity as Identity) };
      await runTx([STORE_META], "readwrite", async (tx) => {
        await reqPromise(tx.objectStore(STORE_META).put(id, "identity"));
      });
      return id as unknown as T;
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
    case "wipe_all": {
      await runTx([STORE_META, STORE_CONTACTS, STORE_GROUPS, STORE_MESSAGES, STORE_PARTIALS], "readwrite", async (tx) => {
        await Promise.all([
          reqPromise(tx.objectStore(STORE_META).clear()),
          reqPromise(tx.objectStore(STORE_CONTACTS).clear()),
          reqPromise(tx.objectStore(STORE_GROUPS).clear()),
          reqPromise(tx.objectStore(STORE_MESSAGES).clear()),
          reqPromise(tx.objectStore(STORE_PARTIALS).clear()),
        ]);
      });
      return null as unknown as T;
    }
    case "write_text_file":
      throw new Error("Web 环境请通过浏览器下载导出文件");
    default:
      throw new Error(`未知 Web 存储命令: ${cmd}`);
  }
}
