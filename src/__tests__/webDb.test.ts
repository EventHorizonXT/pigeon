// P0-1 & P1-13 回归测试：Web/PWA IndexedDB 持久化存储（空白初始态、无共享演示私钥、wipe_all 清空含 groups）
import { afterEach, describe, expect, it } from "vitest";
import { beginActiveWriteSession, endActiveWriteSession } from "../lib/sessionFence";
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
                  getAllKeys: () => makeReq(() => [...st.data.keys()]),
                  count: () => makeReq(() => st.data.size),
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

  it("支持 IndexedDB v2 二进制附件多分片存储、跨片切片读取与 secure_shred_all 彻底清空", async () => {
    installMockIndexedDB();
    const fid = "abcdef0123456789abcdef0123456789";
    const p0 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const p1 = new Uint8Array([9, 10, 11, 12, 13]);
    const enc = (arr: Uint8Array) => btoa(String.fromCharCode(...arr));

    await webDbInvoke("attachment_put_chunk", { fileId: fid, index: 0, dataB64: enc(p0) });
    await webDbInvoke("attachment_put_chunk", { fileId: fid, index: 1, dataB64: enc(p1) });
    const size = await webDbInvoke<number>("attachment_assemble", { fileId: fid, totalChunks: 2 });
    expect(size).toBe(13);

    const info = await webDbInvoke<{ exists: boolean; size: number; verified: boolean; legacy?: boolean }>("attachment_info", { fileId: fid });
    expect(info).toMatchObject({ exists: true, size: 13, verified: false, legacy: false });
    await webDbInvoke("attachment_mark_verified", { fileId: fid });
    expect(await webDbInvoke("attachment_info", { fileId: fid })).toMatchObject({ exists: true, size: 13, verified: true, legacy: false });

    // 跨分片边界读取（offset=6, length=5 -> [7, 8, 9, 10, 11]）
    const slice = await webDbInvoke<{ dataB64: string; totalSize: number; eof: boolean }>("attachment_read_chunk", {
      fileId: fid,
      offset: 6,
      length: 5,
    });
    expect(slice.totalSize).toBe(13);
    expect(slice.eof).toBe(false);
    const decoded = Uint8Array.from(atob(slice.dataB64), (c) => c.charCodeAt(0));
    expect([...decoded]).toEqual([7, 8, 9, 10, 11]);

    // P1-07: 未组装的分片通过 attachment_delete 按前缀彻底清除
    const orphanFid = "11111111111111111111111111111111";
    await webDbInvoke("attachment_put_chunk", { fileId: orphanFid, index: 0, dataB64: enc(p0) });
    await webDbInvoke("attachment_delete", { fileId: orphanFid });
    await expect(webDbInvoke("attachment_assemble", { fileId: orphanFid, totalChunks: 1 })).rejects.toThrow();

    // secure_shred_all 彻底擦除附件
    await webDbInvoke("secure_shred_all");
    expect(await webDbInvoke("attachment_info", { fileId: fid })).toEqual({ exists: false, size: 0, verified: false });
  });

  it("P0-08: Web IndexedDB failed_unlock_reset 同步推进 workspaceEpoch 与 gate_meta，阻断过时代次抹除", async () => {
    installMockIndexedDB();
    const created = await webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
      identity: {
        name: "WebEpoch",
        email: "",
        publicKey: "PUB",
        privateKey: "PRIV",
        fingerprint: "c".repeat(40),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: "ENC",
        createdAt: 100,
      },
    });
    const inc = await webDbInvoke<{ count: number; reachedLimit: boolean; workspaceEpoch: string }>(
      "failed_unlock_increment",
      { limit: 3, expectedEpoch: created.workspaceEpoch },
    );
    expect(inc.count).toBe(1);
    expect(inc.workspaceEpoch).toBe(created.workspaceEpoch);

    const rst = await webDbInvoke<{ workspaceEpoch: string }>("failed_unlock_reset", {
      expectedEpoch: created.workspaceEpoch,
    });
    expect(rst.workspaceEpoch).toBeTruthy();
    expect(rst.workspaceEpoch).not.toBe(created.workspaceEpoch);

    const gate = await webDbInvoke<{ exists: boolean; workspaceEpoch: string }>("identity_gate_status");
    expect(gate.exists).toBe(true);
    expect(gate.workspaceEpoch).toBe(rst.workspaceEpoch);

    // 拿着清零前旧代次的抹除请求必须被严格拒绝！
    await expect(webDbInvoke("secure_shred_all", { expectedEpoch: inc.workspaceEpoch })).rejects.toThrow(/变更|变化|epoch/i);
    // NEW3-P0-02: 非空工作区下 __EMPTY__ 空库清理守卫必须拒绝，防止误清新建身份；清空后则放行清理
    await expect(webDbInvoke("secure_shred_all", { expectedEpoch: "__EMPTY__" })).rejects.toThrow(/变更|变化|epoch/i);
    expect((await webDbInvoke<{ fingerprint: string }>("identity_get"))?.fingerprint).toBe("c".repeat(40));
    await webDbInvoke("secure_shred_all", { expectedEpoch: rst.workspaceEpoch });
    await expect(webDbInvoke("secure_shred_all", { expectedEpoch: "__EMPTY__" })).resolves.toBeNull();
  });

  it("NEW8-P1-01: Web IndexedDB 附件与传输日志变更强制校验 expectedEpoch 与活跃写会话令牌", async () => {
    installMockIndexedDB();
    const created = await webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
      identity: {
        name: "FenceUser",
        email: "",
        publicKey: "PUB",
        privateKey: "PRIV",
        fingerprint: "d".repeat(40),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: "ENC",
        createdAt: 100,
      },
    });
    const tok0 = beginActiveWriteSession();
    const fid = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const chunkB64 = btoa("hello-fence");
    await webDbInvoke("attachment_put_chunk", {
      fileId: fid,
      index: 0,
      dataB64: chunkB64,
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok0,
    });
    await webDbInvoke("attachment_assemble", {
      fileId: fid,
      totalChunks: 1,
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok0,
    });
    await webDbInvoke("file_transfer_upsert", {
      transfer: {
        storageId: fid,
        fileId: "f1",
        senderFpr: "e".repeat(40),
        direction: "in",
        contactId: 1,
        groupId: null,
        status: "receiving",
        verified: false,
        payload: "ENC",
        updatedAt: 100,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok0,
    });

    // 1. 锁屏吊销 tok0（尚未重新解锁）-> 携带旧令牌的 mark_verified / file_transfer_delete / attachment_delete 必须全部被拒绝！
    endActiveWriteSession(tok0);
    await expect(
      webDbInvoke("attachment_mark_verified", {
        fileId: fid,
        meta: { format: "pga2", plainSize: 11, sha256: "a".repeat(64), totalChunks: 1 },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok0,
      }),
    ).rejects.toThrow(/锁定|切换|中止/);
    await expect(
      webDbInvoke("file_transfer_delete", {
        storageId: fid,
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok0,
      }),
    ).rejects.toThrow(/锁定|切换|中止/);
    await expect(
      webDbInvoke("attachment_delete", {
        fileId: fid,
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok0,
      }),
    ).rejects.toThrow(/锁定|切换|中止/);
    expect((await webDbInvoke<{ verified: boolean }>("attachment_info", { fileId: fid })).verified).toBe(false);
    expect(await webDbInvoke<unknown[]>("file_transfer_list")).toHaveLength(1);

    // 2. 重解锁推进 workspaceEpoch 并开启新令牌 tok1 -> 即使不带旧令牌，仅凭旧 workspaceEpoch 同样原子拒绝！
    const rotated = await webDbInvoke<{ workspaceEpoch: string }>("failed_unlock_reset", {
      expectedEpoch: created.workspaceEpoch,
    });
    const tok1 = beginActiveWriteSession();
    try {
      await expect(
        webDbInvoke("attachment_mark_verified", {
          fileId: fid,
          expectedEpoch: created.workspaceEpoch,
        }),
      ).rejects.toThrow(/变更|变化|epoch/i);
      await expect(
        webDbInvoke("file_transfer_delete", {
          storageId: fid,
          expectedEpoch: created.workspaceEpoch,
        }),
      ).rejects.toThrow(/变更|变化|epoch/i);
      expect((await webDbInvoke<{ verified: boolean }>("attachment_info", { fileId: fid })).verified).toBe(false);
      expect(await webDbInvoke<unknown[]>("file_transfer_list")).toHaveLength(1);

      // 3. 新代次 + 新令牌放行提交
      await webDbInvoke("attachment_mark_verified", {
        fileId: fid,
        meta: { format: "pga2", plainSize: 11, sha256: "a".repeat(64), totalChunks: 1 },
        expectedEpoch: rotated.workspaceEpoch,
        expectedSessionToken: tok1,
      });
      await webDbInvoke("file_transfer_delete", {
        storageId: fid,
        expectedEpoch: rotated.workspaceEpoch,
        expectedSessionToken: tok1,
      });
      expect((await webDbInvoke<{ verified: boolean }>("attachment_info", { fileId: fid })).verified).toBe(true);
      expect(await webDbInvoke<unknown[]>("file_transfer_list")).toHaveLength(0);

      // NEW9-P1-01: attachment_cleanup_unverified 校验 expectedEpoch，且清理未组装外发残片时完整保留 verified=true 副本
      const orphanOutFid = "b1c2d3e4f5061728394a5b6c7d8e9f01";
      await webDbInvoke("attachment_put_chunk", {
        fileId: orphanOutFid,
        index: 0,
        dataB64: chunkB64,
        expectedEpoch: rotated.workspaceEpoch,
        expectedSessionToken: tok1,
      });
      await expect(
        webDbInvoke("attachment_cleanup_unverified", {
          keepStorageIds: [],
          expectedEpoch: created.workspaceEpoch,
        }),
      ).rejects.toThrow(/变更|变化|epoch/i);
      const removedCount = await webDbInvoke<number>("attachment_cleanup_unverified", {
        keepStorageIds: [],
        expectedEpoch: rotated.workspaceEpoch,
      });
      expect(removedCount).toBe(1);
      expect((await webDbInvoke<{ exists: boolean; verified: boolean }>("attachment_info", { fileId: fid }))).toMatchObject({
        exists: true,
        verified: true,
      });
      await expect(
        webDbInvoke("attachment_assemble", {
          fileId: orphanOutFid,
          totalChunks: 1,
          expectedEpoch: rotated.workspaceEpoch,
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow(/缺少附件分片/);
    } finally {
      endActiveWriteSession(tok1);
    }
  });

  it("R3-P1-02: commit_replacement_workspace_atomic 拒绝存在残留联系人/消息的非空工作区并保留原记录，空库时原子提交", async () => {
    installMockIndexedDB();
    await resetWebDbConnection();

    // 预置 0 身份 + 1 联系人 + 1 消息（[0, 1, 1]）
    const addedContact = await webDbInvoke<{ id: number }>("contact_add", {
      contact: {
        name: "ResidualPeer",
        publicKey: "pk",
        fingerprint: "bb".repeat(20),
        verified: false,
        createdAt: 100,
      },
    });
    await webDbInvoke("message_add", {
      message: {
        contactId: addedContact.id,
        groupId: null,
        direction: "in",
        body: "residual-body",
        msgId: "RES00001",
        blocks: ["BLK1"],
        signatureOk: true,
        status: "local",
        senderFpr: "bb".repeat(20),
        createdAt: 101,
      },
    });

    await expect(
      webDbInvoke("commit_replacement_workspace_atomic", {
        identity: {
          name: "NewOwner",
          email: "new@test",
          publicKey: "pk-new",
          privateKey: "sk-new",
          fingerprint: "cc".repeat(20),
          curve: "curve25519",
          hasPassphrase: true,
          createdAt: 200,
        },
        settingsEntries: [],
        contacts: [],
        expectedEpoch: "__EMPTY__",
      }),
    ).rejects.toThrow(/工作区非空|残留/);

    // 原 [0, 1, 1] 记录必须原样保留
    expect(await webDbInvoke("identity_get")).toBeNull();
    expect((await webDbInvoke<unknown[]>("contacts_list")).length).toBe(1);
    expect((await webDbInvoke<unknown[]>("messages_list", { contactId: addedContact.id })).length).toBe(1);

    // 清空后正常原子提交成功
    await webDbInvoke("wipe_all");
    const committed = await webDbInvoke<{ identity: { fingerprint: string }; workspaceEpoch: string }>(
      "commit_replacement_workspace_atomic",
      {
        identity: {
          name: "NewOwner",
          email: "new@test",
          publicKey: "pk-new",
          privateKey: "sk-new",
          fingerprint: "cc".repeat(20),
          curve: "curve25519",
          hasPassphrase: true,
          createdAt: 200,
        },
        settingsEntries: [{ key: "primary_pass_verifier_v1", value: "v" }],
        contacts: [
          {
            name: "CleanPeer",
            publicKey: "pk-peer",
            fingerprint: "dd".repeat(20),
            verified: false,
            createdAt: 201,
            messages: [
              {
                direction: "in",
                body: "clean-msg",
                msgId: "CLN00001",
                blocks: ["BLK2"],
                signatureOk: true,
                status: "local",
                senderFpr: "dd".repeat(20),
                createdAt: 202,
              },
            ],
          },
        ],
        expectedEpoch: "__EMPTY__",
      },
    );
    expect(committed.identity.fingerprint).toBe("cc".repeat(20));
    const cleanContacts = await webDbInvoke<{ id: number }[]>("contacts_list");
    expect(cleanContacts.length).toBe(1);
    expect((await webDbInvoke<unknown[]>("messages_list", { contactId: cleanContacts[0].id })).length).toBe(1);
  });

  it("Round-6 Minor 2: Web IndexedDB message_set_status enforces monotonic outgoing status inside transaction", async () => {
    installMockIndexedDB();
    const created = await webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
      identity: {
        name: "MonoUser",
        email: "",
        publicKey: "PUB",
        privateKey: "PRIV",
        fingerprint: "f".repeat(40),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: "ENC",
        createdAt: 100,
      },
    });
    const tok = beginActiveWriteSession();
    const c = await webDbInvoke<{ id: number }>("contact_add", {
      contact: { name: "Peer", publicKey: "PK", fingerprint: "1".repeat(40), verified: false, createdAt: 100 },
    });
    const out = await webDbInvoke<{ id: number; status: string }>("message_add", {
      message: {
        contactId: c.id,
        direction: "out",
        body: "hi",
        msgId: "M_MONO_WEB",
        blocks: [],
        signatureOk: true,
        status: "sending",
        senderFpr: "f".repeat(40),
        createdAt: 101,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    const setSt = (status: string) =>
      webDbInvoke("message_set_status", {
        id: out.id,
        status,
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
      });
    const curSt = async () => (await webDbInvoke<Array<{ id: number; status: string }>>("messages_list", { contactId: c.id }))[0].status;

    await setSt("queued");
    expect(await curSt()).toBe("queued");
    await setSt("sent");
    expect(await curSt()).toBe("sent");
    for (const stale of ["queued", "sending", "partial", "local"]) {
      await setSt(stale);
    }
    expect(await curSt()).toBe("sent");
    await setSt("read");
    expect(await curSt()).toBe("read");
    for (const stale of ["sent", "queued", "sending", "partial", "failed", "local"]) {
      await setSt(stale);
    }
    expect(await curSt()).toBe("read");

    // Round-16 Important A: group_delete commits tombstoneEntry atomically and rolls back both on epoch mismatch!
    await webDbInvoke("group_upsert", {
      group: {
        id: "g_web_atomic",
        name: "WebAtomicGrp",
        creator: "aa",
        members: ["aa", "bb"],
        membershipUnverified: false,
        createdAt: 100,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    const tomb = { key: "pigeon_sync_img_tombstones_v1", value: "enc:web-atomic-tomb" };
    await expect(
      webDbInvoke("group_delete", {
        id: "g_web_atomic",
        tombstoneEntry: tomb,
        expectedEpoch: "wrong-epoch",
        expectedSessionToken: tok,
      }),
    ).rejects.toThrow();
    expect(await webDbInvoke<string | null>("settings_get", { key: tomb.key })).toBeNull();
    expect((await webDbInvoke<Array<{ id: string }>>("groups_list")).some((g) => g.id === "g_web_atomic")).toBe(true);

    await webDbInvoke("group_delete", {
      id: "g_web_atomic",
      tombstoneEntry: tomb,
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    expect(await webDbInvoke<string | null>("settings_get", { key: tomb.key })).toBe(tomb.value);
    expect((await webDbInvoke<Array<{ id: string }>>("groups_list")).some((g) => g.id === "g_web_atomic")).toBe(false);

    // Round-21 Important: message_add_if_absent with requireOwnerExists rejects deleted group/contact atomically!
    await expect(
      webDbInvoke("message_add_if_absent", {
        message: {
          contactId: null,
          groupId: "g_web_atomic",
          direction: "in",
          body: "orphan-group-msg",
          msgId: "M_ORPHAN_G_WEB",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: "aa".repeat(20),
          channel: "relay",
          createdAt: 105,
        },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
        requireOwnerExists: true,
      }),
    ).rejects.toThrow(/目标群组已不存在/);
    await expect(
      webDbInvoke("message_add_if_absent", {
        message: {
          contactId: 999_999,
          groupId: null,
          direction: "in",
          body: "orphan-contact-msg",
          msgId: "M_ORPHAN_C_WEB",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: "bb".repeat(20),
          channel: "relay",
          createdAt: 106,
        },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
        requireOwnerExists: true,
      }),
    ).rejects.toThrow(/目标联系人已不存在/);

    // Round-22 Critical 1: atomic conditional group_delete (onlyIfEmpty*) preserves group if a message exists or members changed, and deletes exact empty match!
    const creatorFpr = "aa".repeat(20);
    await webDbInvoke("group_upsert", {
      group: {
        id: "g_web_cond",
        name: "CondGrp",
        creator: creatorFpr,
        members: [creatorFpr],
        membershipUnverified: false,
        createdAt: 2000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    const insertedCondMsg = await webDbInvoke<{ message: { id: number }; inserted: boolean }>("message_add_if_absent", {
      message: {
        contactId: null,
        groupId: "g_web_cond",
        direction: "in",
        body: "concurrent-msg",
        msgId: "M_COND_WEB_1",
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: "bb".repeat(20),
        channel: "room",
        createdAt: 2001,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      requireOwnerExists: true,
    });
    expect(insertedCondMsg.inserted).toBe(true);
    // Group has a message -> conditional delete MUST be a no-op (neither group nor message deleted!)
    await webDbInvoke("group_delete", {
      id: "g_web_cond",
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      onlyIfEmptyCreatedAt: 2000,
      onlyIfEmptyCreator: creatorFpr,
      onlyIfEmptyMaxMembers: 1,
    });
    expect((await webDbInvoke<Array<{ id: string }>>("groups_list")).some((g) => g.id === "g_web_cond")).toBe(true);
    expect((await webDbInvoke<Array<{ id: number }>>("messages_list_by_group", { groupId: "g_web_cond" })).length).toBe(1);

    // Delete message, add second member -> conditional delete MUST still preserve group!
    await webDbInvoke("message_delete", {
      id: insertedCondMsg.message.id,
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    await webDbInvoke("group_upsert", {
      group: {
        id: "g_web_cond",
        name: "CondGrp",
        creator: creatorFpr,
        members: [creatorFpr, "bb".repeat(20)],
        membershipUnverified: false,
        createdAt: 2000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    await webDbInvoke("group_delete", {
      id: "g_web_cond",
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      onlyIfEmptyCreatedAt: 2000,
      onlyIfEmptyCreator: creatorFpr,
      onlyIfEmptyMaxMembers: 1,
    });
    expect((await webDbInvoke<Array<{ id: string }>>("groups_list")).some((g) => g.id === "g_web_cond")).toBe(true);

    // Restore single-member empty group -> exact conditional delete removes it!
    await webDbInvoke("group_upsert", {
      group: {
        id: "g_web_cond",
        name: "CondGrp",
        creator: creatorFpr,
        members: [creatorFpr],
        membershipUnverified: false,
        createdAt: 2000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
    });
    await webDbInvoke("group_delete", {
      id: "g_web_cond",
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      onlyIfEmptyCreatedAt: 2000,
      onlyIfEmptyCreator: creatorFpr,
      onlyIfEmptyMaxMembers: 1,
    });
    expect((await webDbInvoke<Array<{ id: string }>>("groups_list")).some((g) => g.id === "g_web_cond")).toBe(false);

    // Round-23 Important (I1): group_upsert with renameOnlyIfExists / expectedCurrentName updates ONLY name and NEVER resurrects concurrently kicked members!
    await webDbInvoke("group_upsert", {
      group: {
        id: "g_web_ren",
        name: "OrigName",
        creator: creatorFpr,
        members: [creatorFpr],
        membershipUnverified: false,
        createdAt: 3000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      renameOnlyIfExists: true,
    });
    const renamedLive = await webDbInvoke<{ name: string; members: string[] }>("group_upsert", {
      group: {
        id: "g_web_ren",
        name: "EditedName",
        creator: creatorFpr,
        members: [creatorFpr, "cc".repeat(20)], // stale member list must be ignored!
        membershipUnverified: false,
        createdAt: 3000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      renameOnlyIfExists: true,
    });
    expect(renamedLive.name).toBe("EditedName");
    expect(renamedLive.members).toEqual([creatorFpr]);

    // Rollback with wrong expectedCurrentName -> no-op
    const rollbackNoop = await webDbInvoke<{ name: string; members: string[] }>("group_upsert", {
      group: {
        id: "g_web_ren",
        name: "OrigName",
        creator: creatorFpr,
        members: [creatorFpr, "cc".repeat(20)],
        membershipUnverified: false,
        createdAt: 3000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      renameOnlyIfExists: true,
      expectedCurrentName: "WrongName",
    });
    expect(rollbackNoop.name).toBe("EditedName");

    // Rollback with matching expectedCurrentName -> restores OrigName without resurrecting kicked member!
    const rollbackOk = await webDbInvoke<{ name: string; members: string[] }>("group_upsert", {
      group: {
        id: "g_web_ren",
        name: "OrigName",
        creator: creatorFpr,
        members: [creatorFpr, "cc".repeat(20)],
        membershipUnverified: false,
        createdAt: 3000,
      },
      expectedEpoch: created.workspaceEpoch,
      expectedSessionToken: tok,
      renameOnlyIfExists: true,
      expectedCurrentName: "EditedName",
    });
    expect(rollbackOk.name).toBe("OrigName");
    expect(rollbackOk.members).toEqual([creatorFpr]);
  });
});
