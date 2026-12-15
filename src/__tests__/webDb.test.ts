// P0-1 & P1-13 回归测试：Web/PWA IndexedDB 持久化存储（空白初始态、无共享演示私钥、wipe_all 清空含 groups）
import { afterEach, describe, expect, it } from "vitest";
import { resetWebDbConnection, webDbInvoke } from "../lib/webDb";
import { isDemoMode } from "../lib/db";

/** 轻量内存 IndexedDB 驱动，完整模拟 objectStore / transaction.oncomplete / autoIncrement 语义 */
function installMockIndexedDB() {
  const dbs = new Map<string, Map<string, { keyPath?: string; autoIncrement?: boolean; seq: number; data: Map<unknown, unknown> }>>();

  function makeReq<T>(fn: () => T): IDBRequest<T> {
    const req = {
      result: undefined as unknown as T,
      error: null as DOMException | null,
      onsuccess: null as ((ev: Event) => void) | null,
      onerror: null as ((ev: Event) => void) | null,
    };
    queueMicrotask(() => {
      try {
        req.result = fn();
        req.onsuccess?.({} as Event);
      } catch (e) {
        req.error = e as DOMException;
        req.onerror?.({} as Event);
      }
    });
    return req as unknown as IDBRequest<T>;
  }

  const fakeIdb = {
    open(name: string) {
      const req = {
        result: null as unknown as IDBDatabase,
        error: null as DOMException | null,
        onupgradeneeded: null as ((ev: Event) => void) | null,
        onsuccess: null as ((ev: Event) => void) | null,
        onerror: null as ((ev: Event) => void) | null,
      };
      queueMicrotask(() => {
        const isNew = !dbs.has(name);
        if (isNew) dbs.set(name, new Map());
        const stores = dbs.get(name)!;
        const db = {
          objectStoreNames: { contains: (s: string) => stores.has(s) },
          createObjectStore(s: string, opts?: { keyPath?: string; autoIncrement?: boolean }) {
            stores.set(s, { keyPath: opts?.keyPath, autoIncrement: opts?.autoIncrement, seq: 0, data: new Map() });
            return { createIndex: () => {} };
          },
          close: () => {},
          transaction(names: string[]) {
            const tx = {
              oncomplete: null as (() => void) | null,
              onerror: null as (() => void) | null,
              onabort: null as (() => void) | null,
              error: null as DOMException | null,
              objectStore(s: string) {
                const st = stores.get(s)!;
                return {
                  get: (k: unknown) => makeReq(() => st.data.get(k)),
                  getAll: () => makeReq(() => [...st.data.values()]),
                  put: (v: Record<string, unknown>, k?: unknown) =>
                    makeReq(() => {
                      const key = st.keyPath ? v[st.keyPath] : k;
                      st.data.set(key, structuredClone(v));
                      return key;
                    }),
                  add: (v: Record<string, unknown>) =>
                    makeReq(() => {
                      const copy = structuredClone(v);
                      let key: unknown = st.keyPath ? copy[st.keyPath] : undefined;
                      if (key === undefined && st.autoIncrement) {
                        key = ++st.seq;
                        if (st.keyPath) copy[st.keyPath] = key;
                      }
                      st.data.set(key, copy);
                      return key;
                    }),
                  delete: (k: unknown) =>
                    makeReq(() => {
                      st.data.delete(k);
                      return undefined;
                    }),
                  clear: () =>
                    makeReq(() => {
                      st.data.clear();
                      return undefined;
                    }),
                };
              },
            };
            void names;
            setTimeout(() => tx.oncomplete?.(), 5);
            return tx;
          },
        } as unknown as IDBDatabase;
        req.result = db;
        if (isNew) req.onupgradeneeded?.({} as Event);
        req.onsuccess?.({} as Event);
      });
      return req;
    },
  };

  (globalThis as unknown as { indexedDB?: unknown }).indexedDB = fakeIdb;
}

describe("Web/PWA IndexedDB 持久化存储（P0-1 & P1-13）", () => {
  afterEach(async () => {
    await resetWebDbConnection();
    delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
  });

  it("默认不进入演示模式，首次启动身份为空（绝不预置共享私钥），可持久化保存并彻底清空含 groups", async () => {
    expect(isDemoMode()).toBe(false);

    // 无 IndexedDB 时明确报错，不静默回落共享演示私钥
    await expect(webDbInvoke("identity_get")).rejects.toThrow("IndexedDB");

    installMockIndexedDB();

    // 1. 空白初始态：无硬编码演示身份、无联系人、无群组
    expect(await webDbInvoke("identity_get")).toBeNull();
    expect(await webDbInvoke("contacts_list")).toEqual([]);
    expect(await webDbInvoke("groups_list")).toEqual([]);

    // 2. 写入身份、联系人、群组、消息、设置
    await webDbInvoke("identity_save", {
      identity: {
        name: "独立用户",
        email: "u@example.com",
        publicKey: "PUB",
        privateKey: "PRIV",
        fingerprint: "a".repeat(40),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: "ENC",
        createdAt: 100,
      },
    });
    const contact = await webDbInvoke<{ id: number; name: string }>("contact_add", {
      contact: { id: 0, name: "对端", publicKey: "PUB2", fingerprint: "b".repeat(40), verified: false, createdAt: 101 },
    });
    expect(contact.id).toBe(1);

    await webDbInvoke("group_upsert", {
      group: { id: "sr_1234", name: "持久化群", creator: "a".repeat(40), members: ["a".repeat(40)], createdAt: 102 },
    });
    await webDbInvoke("message_add", {
      message: {
        id: 0,
        contactId: contact.id,
        groupId: null,
        direction: "out",
        body: "落盘消息",
        msgId: "M1",
        blocks: ["B1"],
        signatureOk: true,
        status: "sent",
        senderFpr: "a".repeat(40),
        createdAt: 103,
      },
    });
    await webDbInvoke("settings_set", { key: "blockSize", value: "2400" });

    // 3. 模拟页面刷新（重置连接句柄）后数据完整保留
    await resetWebDbConnection();
    expect((await webDbInvoke<{ name: string }>("identity_get"))?.name).toBe("独立用户");
    expect(await webDbInvoke<unknown[]>("groups_list")).toHaveLength(1);
    expect(await webDbInvoke<unknown[]>("messages_list", { contactId: contact.id })).toHaveLength(1);
    expect(await webDbInvoke("settings_get", { key: "blockSize" })).toBe("2400");

    // 4. wipe_all 彻底清空全部表（含 groups 与 settings）
    await webDbInvoke("wipe_all");
    expect(await webDbInvoke("identity_get")).toBeNull();
    expect(await webDbInvoke("contacts_list")).toEqual([]);
    expect(await webDbInvoke("groups_list")).toEqual([]);
    expect(await webDbInvoke("messages_list", { contactId: contact.id })).toEqual([]);
    expect(await webDbInvoke("settings_get", { key: "blockSize" })).toBeNull();
  });
});
