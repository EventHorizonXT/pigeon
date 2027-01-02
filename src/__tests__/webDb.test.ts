// P0-1 & P1-13 回归测试：Web/PWA IndexedDB 持久化存储（空白初始态、无共享演示私钥、wipe_all 清空含 groups）
import { afterEach, describe, expect, it } from "vitest";
import { beginActiveWriteSession, endActiveWriteSession } from "../lib/sessionFence";
import { resetWebDbConnection, webDbInvoke } from "../lib/webDb";
import { isDemoMode } from "../lib/db";
import type { Message } from "../lib/types";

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
        channel: "relay",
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

  it("R3-1 & R3-4: Web IndexedDB message_replace executes atomically in one transaction and persists endpointId", async () => {
    installMockIndexedDB();
    const tok = beginActiveWriteSession();
    try {
      const created = await webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
        identity: {
          name: "Alice",
          email: "",
          publicKey: "PUB",
          privateKey: "PRIV",
          fingerprint: "aa".repeat(20),
          curve: "curve25519",
          hasPassphrase: true,
          pqKeys: null,
          revokedAt: null,
          createdAt: 100,
        },
      });
      const c = await webDbInvoke<{ id: number }>("contact_add", {
        contact: {
          name: "Bob",
          publicKey: "PK_BOB",
          fingerprint: "bb".repeat(20),
          verified: true,
          createdAt: 100,
        },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
      });
      const old = await webDbInvoke<{ id: number; endpointId: string | null }>("message_add", {
        message: {
          contactId: c.id,
          groupId: null,
          direction: "out",
          body: "draft-A",
          msgId: "WEB_MSG_A",
          blocks: ["BLK_A"],
          signatureOk: true,
          status: "failed",
          senderFpr: "aa".repeat(20),
          channel: "room",
          endpointId: "ep-web-room-2",
          createdAt: 1000,
        },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
      });
      expect(old.endpointId).toBe("ep-web-room-2");

      const replacement = {
        contactId: c.id,
        groupId: null,
        direction: "out",
        body: "draft-B",
        msgId: "WEB_MSG_B",
        blocks: ["BLK_B"],
        signatureOk: true,
        status: "sending",
        senderFpr: "aa".repeat(20),
        channel: "room",
        endpointId: "ep-web-room-2",
        createdAt: 1001,
      };

      // Wrong epoch rejects without deleting A or writing B
      await expect(
        webDbInvoke("message_replace", {
          oldId: old.id,
          expectedMsgId: "WEB_MSG_A",
          expectedSenderFpr: "aa".repeat(20),
          allowedStatuses: ["failed", "local"],
          replacement,
          expectedEpoch: "wrong-epoch",
          expectedSessionToken: tok,
          requireOwnerExists: true,
        }),
      ).rejects.toThrow(/WORKSPACE_EPOCH_MISMATCH/);

      // Forbidden allowedStatuses rejects
      await expect(
        webDbInvoke("message_replace", {
          oldId: old.id,
          expectedMsgId: "WEB_MSG_A",
          expectedSenderFpr: "aa".repeat(20),
          allowedStatuses: ["sent"],
          replacement,
          expectedEpoch: created.workspaceEpoch,
          expectedSessionToken: tok,
          requireOwnerExists: true,
        }),
      ).rejects.toThrow(/无效的替换允许状态/);

      // msgId mismatch returns replaced: false cleanly and leaves A intact
      const badMsgId = await webDbInvoke<{ replaced: boolean; reason: string | null }>("message_replace", {
        oldId: old.id,
        expectedMsgId: "OTHER_ID",
        expectedSenderFpr: "aa".repeat(20),
        allowedStatuses: ["failed", "local"],
        replacement,
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
        requireOwnerExists: true,
      });
      expect(badMsgId.replaced).toBe(false);
      expect(badMsgId.reason).toBe("msg_id_mismatch");

      // Valid atomic replace removes A and inserts B with endpointId in ONE tx
      const ok = await webDbInvoke<{ replaced: boolean; message: { id: number; msgId: string; endpointId: string | null } | null }>(
        "message_replace",
        {
          oldId: old.id,
          expectedMsgId: "WEB_MSG_A",
          expectedSenderFpr: "AA".repeat(20),
          allowedStatuses: ["failed", "local"],
          replacement,
          expectedEpoch: created.workspaceEpoch,
          expectedSessionToken: tok,
          requireOwnerExists: true,
        },
      );
      expect(ok.replaced).toBe(true);
      expect(ok.message?.msgId).toBe("WEB_MSG_B");
      expect(ok.message?.endpointId).toBe("ep-web-room-2");

      const list = await webDbInvoke<Array<{ id: number; msgId: string; endpointId: string | null }>>("messages_list", {
        contactId: c.id,
      });
      expect(list).toHaveLength(1);
      expect(list[0].msgId).toBe("WEB_MSG_B");
      expect(list[0].endpointId).toBe("ep-web-room-2");

      // Subsequent replace on sending row B rejects with status_mismatch
      const sendingRej = await webDbInvoke<{ replaced: boolean; reason: string | null }>("message_replace", {
        oldId: ok.message!.id,
        expectedMsgId: "WEB_MSG_B",
        expectedSenderFpr: "aa".repeat(20),
        allowedStatuses: ["failed", "local"],
        replacement: { ...replacement, msgId: "WEB_MSG_C" },
        expectedEpoch: created.workspaceEpoch,
        expectedSessionToken: tok,
        requireOwnerExists: true,
      });
      expect(sendingRej.replaced).toBe(false);
      expect(sendingRej.reason).toBe("status_mismatch");
    } finally {
      endActiveWriteSession(tok);
    }
  });
});

interface MockIdxSpec {
  name: string;
  keyPath: string;
}
interface MockStoreState {
  keyPath?: string;
  autoIncrement?: boolean;
  seq: number;
  data: Map<IDBValidKey, unknown>;
  indexes: Map<string, MockIdxSpec>;
}
interface MockStats {
  storeGetAll: number;
  storeGetAllKeys: number;
  indexGetAll: Record<string, number>;
  indexGetAllKeys: Record<string, number>;
}

const ALL_MSG_INDEXES: MockIdxSpec[] = [
  { name: "by_contact", keyPath: "contactId" },
  { name: "by_group", keyPath: "groupId" },
  { name: "by_msg_id", keyPath: "msgId" },
];
const FPR_A = "a".repeat(40);
const FPR_B = "b".repeat(40);
const FPR_C = "c".repeat(40);

const makeMsg = (overrides: Record<string, unknown> = {}) => ({
  contactId: 1 as number | null,
  groupId: null as string | null,
  direction: "in",
  body: "m",
  msgId: "M1",
  blocks: [] as string[],
  signatureOk: true,
  status: "local",
  senderFpr: FPR_A,
  createdAt: 100,
  ...overrides,
});

const isValidKey = (v: unknown): v is IDBValidKey =>
  (typeof v === "number" && !Number.isNaN(v)) || typeof v === "string";

const cmpKey = (a: IDBValidKey, b: IDBValidKey) => {
  const diff = (typeof a === "number" ? 0 : 1) - (typeof b === "number" ? 0 : 1);
  if (diff !== 0) return diff;
  return a < b ? -1 : a > b ? 1 : 0;
};

function installIndexedMockIDB(opts?: {
  initialVersion?: number;
  seed?: (stores: Map<string, MockStoreState>) => void;
  omitIndexNames?: boolean;
  onIndexAccess?: (store: string, idx: string) => void;
  onIndexGetAll?: (store: string, idx: string) => void;
  onMessageRequest?: (action: "get" | "add" | "put" | "delete") => void;
  onBeforeMessageAdd?: (value: Record<string, unknown>) => void;
  onBeforeTxComplete?: (mode: IDBTransactionMode) => Error | null | void;
}) {
  const dbs = new Map<string, { version: number; stores: Map<string, MockStoreState> }>();
  const rwQueues = new Map<string, Promise<void>>();
  const stats: MockStats = { storeGetAll: 0, storeGetAllKeys: 0, indexGetAll: {}, indexGetAllKeys: {} };
  const resetStats = () => {
    stats.storeGetAll = 0;
    stats.storeGetAllKeys = 0;
    stats.indexGetAll = {};
    stats.indexGetAllKeys = {};
  };
  let lastDb = "pigeon-secure-db-v1";
  const ensure = (stores: Map<string, MockStoreState>, name: string, o?: { keyPath?: string; autoIncrement?: boolean }) => {
    let st = stores.get(name);
    if (!st) stores.set(name, (st = { keyPath: o?.keyPath, autoIncrement: o?.autoIncrement, seq: 0, data: new Map(), indexes: new Map() }));
    return st;
  };
  const getMap = (name: string) => ensure(dbs.get(lastDb)!.stores, name).data;

  const makeTx = (dbName: string, stores: Map<string, MockStoreState>, mode: IDBTransactionMode) => {
    let aborted = false;
    let settled = false;
    let release: (() => void) | null = null;
    let ready = Promise.resolve();
    const snapshots = new Map<MockStoreState, Pick<MockStoreState, "data" | "seq">>();
    if (mode === "readwrite") {
      const prev = rwQueues.get(dbName) ?? Promise.resolve();
      ready = prev.then(() => {
        for (const st of stores.values()) snapshots.set(st, { data: new Map(st.data), seq: st.seq });
      });
      rwQueues.set(dbName, prev.then(() => new Promise<void>((r) => (release = r))));
    }
    const pending = new Set<Promise<void>>();
    const finish = (kind: "complete" | "abort") => {
      if (settled) return;
      settled = true;
      if (kind === "abort") {
        for (const [st, saved] of snapshots) Object.assign(st, saved);
      }
      release?.();
      release = null;
      if (kind === "abort") tx.onabort?.();
      else tx.oncomplete?.();
    };
    const run = <T,>(fn: () => T, after?: () => void): IDBRequest<T> => {
      const req = { result: undefined as unknown as T, error: null as DOMException | null, onsuccess: null as ((e: Event) => void) | null, onerror: null as ((e: Event) => void) | null };
      const p = ready.then(() => new Promise<void>((res) => queueMicrotask(() => {
        if (aborted) {
          req.error = new DOMException("aborted", "AbortError");
          req.onerror?.({} as Event);
        } else {
          try {
            req.result = fn();
            after?.();
            req.onsuccess?.({} as Event);
          } catch (e) {
            req.error = e as DOMException;
            req.onerror?.({} as Event);
          }
        }
        res();
      })));
      pending.add(p);
      void p.finally(() => pending.delete(p));
      return req as unknown as IDBRequest<T>;
    };
    const tx = {
      error: null as DOMException | null,
      oncomplete: null as (() => void) | null,
      onerror: null as (() => void) | null,
      onabort: null as (() => void) | null,
      abort: () => { aborted = true; finish("abort"); },
      objectStore(s: string) {
        const st = stores.get(s)!;
        const sorted = () => [...st.data.entries()].sort((a, b) => cmpKey(a[0], b[0]));
        const matchIdx = (spec: MockIdxSpec, q?: IDBValidKey) => {
          if (q !== undefined && !isValidKey(q)) throw new DOMException("invalid key", "DataError");
          return sorted().filter(([, v]) => {
            const kv = (v as Record<string, unknown>)[spec.keyPath];
            return isValidKey(kv) && (q === undefined || kv === q);
          });
        };
        return {
          ...(opts?.omitIndexNames ? {} : { indexNames: { contains: (n: string) => st.indexes.has(n) } }),
          index(n: string) {
            opts?.onIndexAccess?.(s, n);
            const spec = st.indexes.get(n);
            if (!spec) throw new DOMException(`Index ${n} not found`, "NotFoundError");
            return {
              keyPath: spec.keyPath,
              getAll: (q?: IDBValidKey) => {
                if (s === "messages") stats.indexGetAll[n] = (stats.indexGetAll[n] ?? 0) + 1;
                return run(() => matchIdx(spec, q).map(([, v]) => structuredClone(v)), () => opts?.onIndexGetAll?.(s, n));
              },
              getAllKeys: (q?: IDBValidKey) => {
                if (s === "messages") stats.indexGetAllKeys[n] = (stats.indexGetAllKeys[n] ?? 0) + 1;
                return run(() => matchIdx(spec, q).map(([k]) => k));
              },
            };
          },
          get: (k: IDBValidKey) => run(
            () => (st.data.has(k) ? structuredClone(st.data.get(k)) : undefined),
            () => { if (s === "messages") opts?.onMessageRequest?.("get"); },
          ),
          getAll: () => run(() => { if (s === "messages") stats.storeGetAll += 1; return sorted().map(([, v]) => structuredClone(v)); }),
          getAllKeys: () => run(() => { if (s === "messages") stats.storeGetAllKeys += 1; return sorted().map(([k]) => k); }),
          count: () => run(() => st.data.size),
          put: (v: unknown, k?: IDBValidKey) => run(() => {
            const copy = structuredClone(v);
            const key = st.keyPath ? ((copy as Record<string, unknown>)[st.keyPath] as IDBValidKey) : (k as IDBValidKey);
            st.data.set(key, copy);
            return key;
          }, () => { if (s === "messages") opts?.onMessageRequest?.("put"); }),
          add: (v: Record<string, unknown>) => run(() => {
            if (s === "messages") opts?.onBeforeMessageAdd?.(v);
            const copy = structuredClone(v);
            let key = st.keyPath ? (copy[st.keyPath] as IDBValidKey | undefined) : undefined;
            if (key === undefined && st.autoIncrement) { key = ++st.seq; if (st.keyPath) copy[st.keyPath] = key; }
            st.data.set(key as IDBValidKey, copy);
            return key as IDBValidKey;
          }, () => { if (s === "messages") opts?.onMessageRequest?.("add"); }),
          delete: (k: IDBValidKey) => run(() => { st.data.delete(k); return undefined; }, () => {
            if (s === "messages") opts?.onMessageRequest?.("delete");
          }),
          clear: () => run(() => { st.data.clear(); return undefined; }),
        };
      },
    };
    const poll = () => {
      if (aborted || settled) return;
      if (pending.size > 0) void Promise.all([...pending]).then(() => setTimeout(poll, 0));
      else {
        const failErr = opts?.onBeforeTxComplete?.(mode);
        if (failErr) {
          aborted = true;
          tx.error = failErr as unknown as DOMException;
          finish("abort");
          return;
        }
        finish("complete");
      }
    };
    if (mode !== "versionchange") void ready.then(() => setTimeout(poll, 1));
    return { tx, waitIdle: async () => { while (pending.size > 0) await Promise.all([...pending]); } };
  };

  (globalThis as unknown as { indexedDB?: unknown }).indexedDB = {
    open(name: string, version?: number) {
      lastDb = name;
      const req = { result: null as unknown as IDBDatabase, error: null as DOMException | null, transaction: null as unknown as IDBTransaction, onupgradeneeded: null as ((e: Event) => void) | null, onsuccess: null as ((e: Event) => void) | null, onerror: null as ((e: Event) => void) | null, onblocked: null as ((e: Event) => void) | null };
      queueMicrotask(async () => {
        let entry = dbs.get(name);
        const isNew = !entry;
        if (!entry) {
          entry = { version: opts?.initialVersion ?? 0, stores: new Map() };
          opts?.seed?.(entry.stores);
          dbs.set(name, entry);
        }
        const target = version ?? 1;
        const db = {
          onversionchange: null as ((e: Event) => void) | null,
          objectStoreNames: { contains: (s: string) => entry!.stores.has(s) },
          createObjectStore: (s: string, o?: { keyPath?: string; autoIncrement?: boolean }) => {
            const st = ensure(entry!.stores, s, o);
            return { createIndex: (n: string, kp: string) => (st.indexes.set(n, { name: n, keyPath: kp }), {}) };
          },
          close: () => {},
          transaction: (_n: string[], mode: IDBTransactionMode = "readonly") => makeTx(name, entry!.stores, mode).tx,
        } as unknown as IDBDatabase;
        req.result = db;
        if ((isNew && opts?.initialVersion === undefined) || target > entry.version) {
          entry.version = target;
          const up = makeTx(name, entry.stores, "versionchange");
          req.transaction = up.tx as unknown as IDBTransaction;
          req.onupgradeneeded?.({} as Event);
          await up.waitIdle();
          up.tx.oncomplete?.();
        }
        req.onsuccess?.({} as Event);
      });
      return req;
    },
  };
  return { stats, resetStats, getMap };
}

function seedV5(
  stores: Map<string, MockStoreState>,
  opts: {
    indexes?: MockIdxSpec[];
    migrated?: boolean;
    clean?: string;
    messages?: Array<Record<string, unknown>>;
    contacts?: Array<Record<string, unknown>>;
    groups?: Array<Record<string, unknown>>;
  } = {},
) {
  const mk = (name: string, keyPath?: string, autoIncrement?: boolean) => {
    const st: MockStoreState = { keyPath, autoIncrement, seq: 0, data: new Map(), indexes: new Map() };
    stores.set(name, st);
    return st;
  };
  const meta = mk("meta");
  mk("gate_meta").data.set("primary", { exists: true, hasPassphrase: false, workspaceEpoch: "ep-1" });
  const contacts = mk("contacts", "id", true);
  const groups = mk("groups", "id");
  const messages = mk("messages", "id", true);
  ["partials", "attachments", "attachment_chunks", "file_transfers"].forEach((s) => mk(s, s === "partials" ? "msgId" : s === "attachments" ? "fileId" : s === "file_transfers" ? "storageId" : undefined));
  meta.data.set("setting:workspace_epoch_v1", "ep-1");
  if (opts.migrated) meta.data.set("web_v5_dedup_migrated_v1", "1");
  if (opts.clean !== undefined) meta.data.set("web_msg_id_index_clean_v1", opts.clean);
  for (const idx of opts.indexes ?? []) messages.indexes.set(idx.name, idx);
  for (const c of opts.contacts ?? []) { contacts.data.set(Number(c.id), structuredClone(c)); contacts.seq = Math.max(contacts.seq, Number(c.id)); }
  for (const g of opts.groups ?? []) groups.data.set(String(g.id), structuredClone(g));
  for (const m of opts.messages ?? []) { messages.data.set(Number(m.id), structuredClone(m)); messages.seq = Math.max(messages.seq, Number(m.id)); }
}

describe("Web IndexedDB 按索引读取与去重优化（P0）", () => {
  afterEach(async () => {
    await resetWebDbConnection();
    delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
  });

  it("新库使用索引读写，保留未归属(null/缺字段)、createdAt+id 排序、守卫与并发原子性且 0 次全库扫描", async () => {
    const mock = installIndexedMockIDB();
    const created = await webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
      identity: { name: "Idx", email: "", publicKey: "PUB", privateKey: "PRIV", fingerprint: FPR_A, curve: "curve25519", hasPassphrase: false, pqKeys: "ENC", createdAt: 1 },
    });
    const tok = beginActiveWriteSession();
    try {
      const c1 = await webDbInvoke<{ id: number }>("contact_add", { contact: { name: "C1", publicKey: "PK", fingerprint: FPR_B, verified: false, createdAt: 1 } });
      await webDbInvoke("group_upsert", { group: { id: "g1", name: "G1", creator: FPR_A, members: [FPR_A], createdAt: 1 } });
      mock.resetStats();

      const seeds = [
        makeMsg({ contactId: c1.id, body: "dm-tie-1", msgId: "DM_1", createdAt: 200 }),
        makeMsg({ contactId: c1.id, direction: "out", body: "dm-early", msgId: "DM_2", status: "sent", createdAt: 100 }),
        makeMsg({ contactId: c1.id, body: "dm-tie-2", msgId: "DM_3", createdAt: 200 }),
        makeMsg({ contactId: 0, body: "dm-zero", msgId: "DM_0", createdAt: 50 }),
        makeMsg({ contactId: null, groupId: "g1", body: "grp-tie-1", msgId: "G_1", senderFpr: FPR_B, createdAt: 300 }),
        makeMsg({ contactId: null, groupId: "g1", body: "grp-early", msgId: "G_2", createdAt: 150 }),
        makeMsg({ contactId: null, groupId: "g1", body: "grp-tie-2", msgId: "G_1", senderFpr: FPR_C, createdAt: 300 }),
        makeMsg({ contactId: null, groupId: "", body: "grp-empty", msgId: "G_0", createdAt: 70 }),
        makeMsg({ contactId: null, body: "unassigned-null", msgId: "U_1", createdAt: 400 }),
      ];
      const added = [];
      for (const message of seeds) added.push(await webDbInvoke<{ id: number }>("message_add", { message, expectedEpoch: created.workspaceEpoch, expectedSessionToken: tok }));
      const msgMap = mock.getMap("messages");
      msgMap.set(999, { id: 999, direction: "in", body: "unassigned-missing", msgId: "U_2", blocks: [], signatureOk: true, status: "local", senderFpr: FPR_A, createdAt: 400 });
      msgMap.set(1000, makeMsg({ id: 1000, contactId: Number.NaN, msgId: "NAN_1", createdAt: 10 }));
      expect(mock.stats.storeGetAll).toBe(0);
      expect(mock.stats.indexGetAll.by_contact ?? 0).toBe(0);
      expect(mock.stats.indexGetAll.by_group ?? 0).toBe(0);

      // 读取排序与未归属语义
      mock.resetStats();
      expect((await webDbInvoke<Array<{ body: string }>>("messages_list", { contactId: c1.id })).map((r) => r.body)).toEqual(["dm-early", "dm-tie-1", "dm-tie-2"]);
      expect((await webDbInvoke<Array<{ body: string }>>("messages_list", { contactId: 0 })).map((r) => r.body)).toEqual(["dm-zero"]);
      expect(await webDbInvoke("messages_list", { contactId: Number.NaN })).toEqual([]);
      expect((await webDbInvoke<Array<{ msgId: string }>>("messages_list", { contactId: null })).map((r) => r.msgId)).toEqual(["U_1", "U_2"]);
      expect((await webDbInvoke<Array<{ body: string }>>("messages_list_by_group", { groupId: "g1" })).map((r) => r.body)).toEqual(["grp-early", "grp-tie-1", "grp-tie-2"]);
      expect((await webDbInvoke<Array<{ body: string }>>("messages_list_by_group", { groupId: "" })).map((r) => r.body)).toEqual(["grp-empty"]);
      expect(mock.stats).toMatchObject({ storeGetAll: 0, storeGetAllKeys: 1, indexGetAll: { by_contact: 2, by_group: 2 }, indexGetAllKeys: { by_contact: 1, by_group: 1 } });

      // message_exists_by_msg_id 精确匹配与 senderFpr/groupId 守卫
      mock.resetStats();
      for (const [args, expected] of [
        [{ msgId: "G_1", senderFpr: FPR_B, groupId: "g1" }, true],
        [{ msgId: "G_1", senderFpr: FPR_C, groupId: "g1" }, true],
        [{ msgId: "G_1", senderFpr: "9".repeat(40), groupId: "g1" }, false],
        [{ msgId: "G_1", senderFpr: FPR_B, groupId: "g2" }, false],
        [{ msgId: "  G_1  " }, false],
      ] as const) {
        expect(await webDbInvoke("message_exists_by_msg_id", { ...args })).toBe(expected);
      }
      expect(mock.stats).toMatchObject({ storeGetAll: 0, indexGetAll: { by_msg_id: 5 } });

      // 去重守卫矩阵（trim、方向、群入站 senderFpr 大小写、空白 msgId）
      mock.resetStats();
      const dedupCases: Array<[Record<string, unknown>, boolean, number?]> = [
        [makeMsg({ contactId: c1.id, msgId: "  DM_1  " }), false, added[0].id],
        [makeMsg({ contactId: c1.id, direction: "out", msgId: "DM_1" }), true],
        [makeMsg({ contactId: null, groupId: "g1", msgId: " G_1 ", senderFpr: FPR_B.toUpperCase() }), false, added[4].id],
        [makeMsg({ contactId: null, groupId: "g1", msgId: "G_1", senderFpr: "d".repeat(40) }), true],
        [makeMsg({ contactId: c1.id, msgId: "   " }), true],
        [makeMsg({ contactId: c1.id, msgId: "" }), true],
      ];
      for (const [message, inserted, id] of dedupCases) {
        const res = await webDbInvoke<{ message: { id: number; channel: string | null }; inserted: boolean }>("message_add_if_absent", { message, expectedEpoch: created.workspaceEpoch, expectedSessionToken: tok });
        expect(res.inserted).toBe(inserted);
        if (id !== undefined) {
          expect(res.message.id).toBe(id);
          expect(res.message.channel).toBeNull();
        }
      }

      // 并发串行原子去重 + epoch 守卫
      const race = makeMsg({ contactId: c1.id, msgId: "RACE_1", createdAt: 600 });
      const [r1, r2] = await Promise.all([
        webDbInvoke<{ message: { id: number }; inserted: boolean }>("message_add_if_absent", { message: race, expectedEpoch: created.workspaceEpoch, expectedSessionToken: tok }),
        webDbInvoke<{ message: { id: number }; inserted: boolean }>("message_add_if_absent", { message: race, expectedEpoch: created.workspaceEpoch, expectedSessionToken: tok }),
      ]);
      expect([r1.inserted, r2.inserted].filter(Boolean)).toHaveLength(1);
      expect(r1.message.id).toBe(r2.message.id);
      expect(mock.stats.storeGetAll).toBe(0);
      await expect(webDbInvoke("message_add_if_absent", { message: makeMsg({ contactId: c1.id, msgId: "BAD_EP" }), expectedEpoch: "wrong", expectedSessionToken: tok })).rejects.toThrow(/变更|变化|epoch/i);
      expect(await webDbInvoke("message_exists_by_msg_id", { msgId: "BAD_EP" })).toBe(false);
    } finally {
      endActiveWriteSession(tok);
    }
  });

  it.each([300, 600])("未归属消息有 %i 条时，分批读取与整表回退都排除私聊和群聊并维持顺序", async (count) => {
    const messages = Array.from({ length: 900 }, (_, i) =>
      makeMsg({
        id: i + 1,
        msgId: String(i),
        contactId: i >= count && i % 2 === 0 ? 1 : null,
        groupId: i >= count && i % 2 !== 0 ? "g" : null,
        createdAt: 900 - i,
      }),
    );
    const mock = installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => seedV5(stores, { indexes: ALL_MSG_INDEXES, migrated: true, messages }),
    });
    const rows = await webDbInvoke<{ id: number }[]>("messages_list", { contactId: null });
    expect(rows.map((m) => m.id)).toEqual(Array.from({ length: count }, (_, i) => count - i));
    expect(mock.stats.storeGetAll).toBe(count === 600 ? 1 : 0);
  });

  it("add 请求成功但事务尚未提交时锁屏，旧消息回滚且重开后能正常写入", async () => {
    const stale = beginActiveWriteSession();
    installIndexedMockIDB({ onMessageRequest: (op) => { if (op === "add") endActiveWriteSession(stale); } });
    const insert = (expectedSessionToken: number) =>
      webDbInvoke("message_add_if_absent", { message: makeMsg(), expectedSessionToken });
    await expect(insert(stale)).rejects.toThrow("过时写入");
    expect(await webDbInvoke("messages_list", { contactId: 1 })).toEqual([]);
    const current = beginActiveWriteSession();
    try {
      expect(await insert(current)).toMatchObject({ inserted: true });
    } finally {
      endActiveWriteSession(current);
    }
  });

  it.each(["get", "put"])("更新送达状态时在 %s 回调锁屏，事务应回滚为原状态", async (stage) => {
    const token = beginActiveWriteSession();
    const requests: string[] = [];
    const mock = installIndexedMockIDB({
      initialVersion: 5,
      seed: (s) => seedV5(s, {
        indexes: ALL_MSG_INDEXES, migrated: true,
        messages: [makeMsg({ id: 1, direction: "out", status: "queued" })],
      }),
      onMessageRequest: (op) => {
        requests.push(op);
        if (op === stage) endActiveWriteSession(token);
      },
    });
    try {
      await expect(webDbInvoke("message_set_status", {
        id: 1, status: "sent", expectedSessionToken: token,
      })).rejects.toThrow("过时写入");
      expect(requests).toEqual(stage === "get" ? ["get"] : ["get", "put"]);
      expect(mock.getMap("messages").get(1)).toMatchObject({ status: "queued" });
    } finally {
      endActiveWriteSession(token);
    }
  });

  it("同名旧索引若指向不兼容字段，查询和查重均安全回退", async () => {
    installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => seedV5(stores, {
        indexes: ALL_MSG_INDEXES.map(({ name }) => ({ name, keyPath: "legacy" })),
        migrated: true,
        clean: "1",
        messages: [
          makeMsg({ id: 1 }),
          makeMsg({ id: 2, contactId: null, groupId: "g1", msgId: "g" }),
          makeMsg({ id: 3, contactId: null, msgId: "u", legacy: 1 }),
        ],
      }),
    });
    expect(await webDbInvoke("messages_list", { contactId: 1 })).toMatchObject([{ id: 1 }]);
    expect(await webDbInvoke("messages_list_by_group", { groupId: "g1" })).toMatchObject([{ id: 2 }]);
    expect(await webDbInvoke("messages_list", { contactId: null })).toMatchObject([{ id: 3 }]);
    expect(await webDbInvoke("message_exists_by_msg_id", { msgId: "M1" })).toBe(true);
    expect(await webDbInvoke("message_add_if_absent", { message: makeMsg() })).toMatchObject({
      inserted: false, message: { id: 1 },
    });
  });

  it("旧库 id=1(' Foo ') 与 id=13('Foo') 并存时严格先命中 id=1（未知/脏/部分索引均一致）", async () => {
    const cases: Array<{
      name: string;
      indexes: MockIdxSpec[];
      clean?: string;
      existing: Array<Record<string, unknown>>;
      incoming: Record<string, unknown>;
      expectCleanMeta: string | undefined;
      expectGetAllAfterFirst?: number;
      expectScopeIdx?: "by_contact" | "by_group";
    }> = [
      {
        name: "unknown-state-dm",
        indexes: ALL_MSG_INDEXES,
        existing: [makeMsg({ id: 1, msgId: " Foo " }), makeMsg({ id: 13, msgId: "Foo" })],
        incoming: makeMsg({ msgId: "Foo" }),
        expectCleanMeta: "0",
      },
      {
        name: "dirty-state-dm-uses-by_contact",
        indexes: ALL_MSG_INDEXES,
        clean: "0",
        existing: [makeMsg({ id: 1, msgId: " Foo " }), makeMsg({ id: 13, msgId: "Foo" })],
        incoming: makeMsg({ msgId: "Foo" }),
        expectCleanMeta: "0",
        expectGetAllAfterFirst: 0,
        expectScopeIdx: "by_contact",
      },
      {
        name: "dirty-state-group-uses-by_group",
        indexes: ALL_MSG_INDEXES,
        clean: "0",
        existing: [
          makeMsg({ id: 1, contactId: null, groupId: "g1", msgId: " Foo " }),
          makeMsg({ id: 13, contactId: null, groupId: "g1", msgId: "Foo" }),
        ],
        incoming: makeMsg({ contactId: null, groupId: "g1", msgId: "Foo", senderFpr: FPR_A.toUpperCase() }),
        expectCleanMeta: "0",
        expectGetAllAfterFirst: 0,
        expectScopeIdx: "by_group",
      },
      {
        name: "dirty-state-unassigned-missing-fields",
        indexes: ALL_MSG_INDEXES,
        clean: "0",
        existing: [
          { id: 1, direction: "in", body: "u1", msgId: " Foo ", blocks: [], signatureOk: true, status: "local", senderFpr: FPR_A, createdAt: 1 },
          makeMsg({ id: 13, contactId: null, groupId: null, msgId: "Foo" }),
        ],
        incoming: makeMsg({ contactId: null, groupId: null, msgId: "Foo" }),
        expectCleanMeta: "0",
        expectGetAllAfterFirst: 0,
      },
      {
        name: "partial-index-only-by_msg_id",
        indexes: [{ name: "by_msg_id", keyPath: "msgId" }],
        clean: "0",
        existing: [makeMsg({ id: 1, msgId: " Foo " }), makeMsg({ id: 13, msgId: "Foo" })],
        incoming: makeMsg({ msgId: "Foo" }),
        expectCleanMeta: "0",
      },
    ];

    for (const tc of cases) {
      await resetWebDbConnection();
      const mock = installIndexedMockIDB({
        initialVersion: 5,
        seed: (stores) => seedV5(stores, { indexes: tc.indexes, migrated: true, clean: tc.clean, messages: tc.existing }),
      });
      const res = await webDbInvoke<{ message: { id: number; msgId: string }; inserted: boolean }>("message_add_if_absent", { message: tc.incoming });
      expect(res.inserted, tc.name).toBe(false);
      expect(res.message.id, tc.name).toBe(1);
      expect(res.message.msgId, tc.name).toBe(" Foo ");
      expect(mock.getMap("meta").get("web_msg_id_index_clean_v1"), tc.name).toBe(tc.expectCleanMeta);
      if (tc.expectGetAllAfterFirst !== undefined) expect(mock.stats.storeGetAll, tc.name).toBe(tc.expectGetAllAfterFirst);
      if (tc.expectScopeIdx) expect(mock.stats.indexGetAll[tc.expectScopeIdx], tc.name).toBe(1);
      expect(mock.stats.indexGetAll.by_msg_id ?? 0, tc.name).toBe(0);
    }
  });

  it("旧库兼容：已规整 v5 库一次判定转纯索引、replace 脏 msgId 标记 0、v4 升级标记 0、缺索引/错误区分与回调吊销中止", async () => {
    // 1. 已规整旧 v5 库首次未命中判定为 "1"，后续写入仅走 by_msg_id
    const cleanV5 = installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => seedV5(stores, { indexes: ALL_MSG_INDEXES, migrated: true, messages: [makeMsg({ id: 1, msgId: "C1" })] }),
    });
    await webDbInvoke("message_add", { message: makeMsg({ msgId: "C2" }) });
    expect(cleanV5.getMap("meta").get("web_msg_id_index_clean_v1")).toBe("1");
    cleanV5.resetStats();
    await webDbInvoke("message_add", { message: makeMsg({ msgId: "C3" }) });
    expect(cleanV5.stats).toMatchObject({ storeGetAll: 0, indexGetAll: { by_msg_id: 1 } });

    // 2. commit_replacement_workspace_atomic 写入含未 trim msgId 时标记 "0" 且保留去重
    await webDbInvoke("wipe_all");
    await webDbInvoke("commit_replacement_workspace_atomic", {
      identity: { name: "R", email: "", publicKey: "PUB", privateKey: "PRIV", fingerprint: FPR_A, curve: "curve25519", hasPassphrase: false, createdAt: 1 },
      settingsEntries: [],
      contacts: [{ name: "P", publicKey: "PK", fingerprint: FPR_B, verified: false, createdAt: 1, messages: [makeMsg({ msgId: "  RAW  ", senderFpr: FPR_B })] }],
      expectedEpoch: "__EMPTY__",
    });
    expect(cleanV5.getMap("meta").get("web_msg_id_index_clean_v1")).toBe("0");
    const cid = (await webDbInvoke<Array<{ id: number }>>("contacts_list"))[0].id;
    cleanV5.resetStats();
    expect((await webDbInvoke<{ inserted: boolean }>("message_add_if_absent", { message: makeMsg({ contactId: cid, msgId: "RAW", senderFpr: FPR_B }) })).inserted).toBe(false);
    expect(cleanV5.stats.storeGetAll).toBe(0);
    expect(cleanV5.stats.indexGetAll.by_contact).toBe(1);
    await resetWebDbConnection();

    // 3. v4->v5 迁移存活行含未 trim msgId 标记 "0"
    const v4 = installIndexedMockIDB({
      initialVersion: 4,
      seed: (stores) => seedV5(stores, { indexes: ALL_MSG_INDEXES, migrated: false, messages: [makeMsg({ id: 1, msgId: " V4 " })] }),
    });
    expect(await webDbInvoke<unknown[]>("messages_list", { contactId: 1 })).toHaveLength(1);
    expect(v4.getMap("meta").get("web_msg_id_index_clean_v1")).toBe("0");
    await resetWebDbConnection();

    // 4. 仅含 by_msg_id 时列表回退 getAll，存在性检查与新写入仍走 by_msg_id
    const partial = installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => seedV5(stores, { indexes: [{ name: "by_msg_id", keyPath: "msgId" }], migrated: true, clean: "1", messages: [makeMsg({ id: 1, contactId: 7, msgId: "P1" }), makeMsg({ id: 2, contactId: null, groupId: "gp", msgId: "P2" })] }),
    });
    expect(await webDbInvoke<unknown[]>("messages_list", { contactId: 7 })).toHaveLength(1);
    expect(await webDbInvoke<unknown[]>("messages_list", { contactId: null })).toHaveLength(0);
    expect(await webDbInvoke<unknown[]>("messages_list_by_group", { groupId: "gp" })).toHaveLength(1);
    expect(partial.stats.storeGetAll).toBe(3);
    partial.resetStats();
    expect(await webDbInvoke("message_exists_by_msg_id", { msgId: "P1" })).toBe(true);
    expect((await webDbInvoke<{ inserted: boolean }>("message_add_if_absent", { message: makeMsg({ contactId: 7, msgId: "P3" }) })).inserted).toBe(true);
    expect(partial.stats).toMatchObject({ storeGetAll: 0, indexGetAll: { by_msg_id: 2 } });
    await resetWebDbConnection();

    // 5. 无 indexNames 时 NotFoundError 回退，InvalidStateError 上抛
    installIndexedMockIDB({ initialVersion: 5, omitIndexNames: true, seed: (s) => seedV5(s, { migrated: true }), onIndexAccess: () => { throw new DOMException("missing", "NotFoundError"); } });
    expect(await webDbInvoke("message_exists_by_msg_id", { msgId: "X" })).toBe(false);
    await resetWebDbConnection();
    installIndexedMockIDB({ initialVersion: 5, omitIndexNames: true, seed: (s) => seedV5(s, { migrated: true }), onIndexAccess: () => { throw new DOMException("closed", "InvalidStateError"); } });
    await expect(webDbInvoke("message_exists_by_msg_id", { msgId: "X" })).rejects.toThrow("closed");
    await resetWebDbConnection();

    // 6. by_msg_id 与回退 by_contact 回调内吊销写会话均中止且 0 新增
    let hook: ((s: string, i: string) => void) | null = null;
    const rev = installIndexedMockIDB({
      initialVersion: 5,
      seed: (s) => seedV5(s, { indexes: ALL_MSG_INDEXES, migrated: true, clean: "1" }),
      onIndexGetAll: (s, i) => hook?.(s, i),
    });
    await webDbInvoke("messages_list", { contactId: 1 });
    for (const [cleanState, targetIdx] of [["1", "by_msg_id"], ["0", "by_contact"]] as const) {
      rev.getMap("meta").set("web_msg_id_index_clean_v1", cleanState);
      const tok = beginActiveWriteSession();
      hook = (s, i) => { if (s === "messages" && i === targetIdx) endActiveWriteSession(tok); };
      await expect(webDbInvoke("message_add_if_absent", { message: makeMsg({ msgId: `REV_${cleanState}` }), expectedEpoch: "ep-1", expectedSessionToken: tok })).rejects.toThrow();
    }
    hook = null;
    expect(rev.getMap("messages").size).toBe(0);
  });

  it("R4-5: message_replace 事务回滚（delete 后吊销令牌 / add 抛错 / tx 完成失败）与完整 B 契约校验", async () => {
    let activeTok: number | null = null;
    let revokeOnDelete = false;
    let throwOnAdd = false;
    let failNextRwComplete = false;

    const mock = installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => {
        seedV5(stores, { indexes: ALL_MSG_INDEXES, migrated: true, clean: "1" });
        const contacts = stores.get("contacts") ?? { keyPath: "id", autoIncrement: true, seq: 1, data: new Map(), indexes: new Map() };
        contacts.data.set(1, { id: 1, name: "Bob", publicKey: "PK_B", fingerprint: FPR_B, verified: true, createdAt: 1 });
        contacts.seq = 1;
        stores.set("contacts", contacts);
      },
      onMessageRequest: (action) => {
        if (action === "delete" && revokeOnDelete && activeTok !== null) {
          revokeOnDelete = false;
          endActiveWriteSession(activeTok);
        }
      },
      onBeforeMessageAdd: () => {
        if (throwOnAdd) {
          throwOnAdd = false;
          throw new DOMException("QuotaExceeded", "QuotaExceededError");
        }
      },
      onBeforeTxComplete: (mode) => {
        if (mode === "readwrite" && failNextRwComplete) {
          failNextRwComplete = false;
          return new DOMException("CommitAbort", "AbortError");
        }
        return null;
      },
    });

    const tok1 = beginActiveWriteSession();
    activeTok = tok1;
    try {
      const oldA = await webDbInvoke<{ id: number; msgId: string }>("message_add", {
        message: makeMsg({
          contactId: 1,
          direction: "out",
          body: "old-A",
          msgId: "WEB_TX_A",
          status: "failed",
          senderFpr: FPR_A,
          channel: "room",
          endpointId: "ep-1",
        }),
        expectedEpoch: "ep-1",
        expectedSessionToken: tok1,
      });

      const validB = makeMsg({
        contactId: 1,
        direction: "out",
        body: "new-B",
        msgId: "WEB_TX_B",
        status: "sending",
        senderFpr: FPR_A,
        channel: "room",
        endpointId: "ep-1",
      });

      // 1. B 契约拒绝：非法状态 sent / 空 msgId / 复用 old.msgId / 非 room 带 endpointId / 异身份 / 改 endpointId / 缺 owner
      await expect(
        webDbInvoke("message_replace", {
          oldId: oldA.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...validB, status: "sent" },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow(/sending.*local/);
      await expect(
        webDbInvoke("message_replace", {
          oldId: oldA.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...validB, msgId: "   " },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow(/msgId/);
      await expect(
        webDbInvoke("message_replace", {
          oldId: oldA.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...validB, msgId: "WEB_TX_A" },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow(/复用/);
      await expect(
        webDbInvoke("message_replace", {
          oldId: oldA.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...validB, channel: "relay", endpointId: "ep-1" },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow(/endpointId/);

      const wrongSender = await webDbInvoke<{ replaced: boolean; reason: string | null }>("message_replace", {
        oldId: oldA.id,
        expectedMsgId: "WEB_TX_A",
        expectedSenderFpr: FPR_A,
        allowedStatuses: ["failed"],
        replacement: { ...validB, senderFpr: FPR_C },
        expectedEpoch: "ep-1",
        expectedSessionToken: tok1,
      });
      expect(wrongSender).toMatchObject({ replaced: false, reason: "replacement_sender_mismatch" });

      const wrongEp = await webDbInvoke<{ replaced: boolean; reason: string | null }>("message_replace", {
        oldId: oldA.id,
        expectedMsgId: "WEB_TX_A",
        expectedSenderFpr: FPR_A,
        allowedStatuses: ["failed"],
        replacement: { ...validB, endpointId: "ep-2" },
        expectedEpoch: "ep-1",
        expectedSessionToken: tok1,
      });
      expect(wrongEp).toMatchObject({ replaced: false, reason: "endpoint_mismatch" });

      // 2. delete 之后、add 之前吊销写令牌 -> 事务原子回滚，A 完好留存且 B 不存在
      revokeOnDelete = true;
      await expect(
        webDbInvoke("message_replace", {
          oldId: oldA.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: validB,
          expectedEpoch: "ep-1",
          expectedSessionToken: tok1,
        }),
      ).rejects.toThrow();
      const rowsAfterRevoke = [...mock.getMap("messages").values()] as Array<{ id: number; msgId: string }>;
      expect(rowsAfterRevoke).toHaveLength(1);
      expect(rowsAfterRevoke[0]).toMatchObject({ id: oldA.id, msgId: "WEB_TX_A" });
    } finally {
      endActiveWriteSession(tok1);
    }

    const tok2 = beginActiveWriteSession();
    activeTok = tok2;
    try {
      const existing = [...mock.getMap("messages").values()][0] as { id: number; msgId: string };
      const validB = makeMsg({
        contactId: 1,
        direction: "out",
        body: "new-B",
        msgId: "WEB_TX_B2",
        status: "sending",
        senderFpr: FPR_A,
        channel: "room",
        endpointId: "ep-1",
      });

      // 3. delete 之后 add 抛错 -> 事务原子回滚，A 完好留存且 B 不存在
      throwOnAdd = true;
      await expect(
        webDbInvoke("message_replace", {
          oldId: existing.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: validB,
          expectedEpoch: "ep-1",
          expectedSessionToken: tok2,
        }),
      ).rejects.toThrow(/QuotaExceeded/);
      const rowsAfterAddErr = [...mock.getMap("messages").values()] as Array<{ id: number; msgId: string }>;
      expect(rowsAfterAddErr).toHaveLength(1);
      expect(rowsAfterAddErr[0]).toMatchObject({ id: existing.id, msgId: "WEB_TX_A" });

      // 4. delete + add 均完成后 tx 提交阶段中止 -> 事务原子回滚，A 完好留存且 B 不存在
      failNextRwComplete = true;
      await expect(
        webDbInvoke("message_replace", {
          oldId: existing.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: validB,
          expectedEpoch: "ep-1",
          expectedSessionToken: tok2,
        }),
      ).rejects.toThrow();
      const rowsAfterCommitErr = [...mock.getMap("messages").values()] as Array<{ id: number; msgId: string }>;
      expect(rowsAfterCommitErr).toHaveLength(1);
      expect(rowsAfterCommitErr[0]).toMatchObject({ id: existing.id, msgId: "WEB_TX_A" });

      // 5. 正常提交后 A 消失、仅存 B
      const ok = await webDbInvoke<{ replaced: boolean; message: { msgId: string; endpointId: string | null } | null }>(
        "message_replace",
        {
          oldId: existing.id,
          expectedMsgId: "WEB_TX_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: validB,
          expectedEpoch: "ep-1",
          expectedSessionToken: tok2,
        },
      );
      expect(ok.replaced).toBe(true);
      expect(ok.message).toMatchObject({ msgId: "WEB_TX_B2", endpointId: "ep-1" });
      const finalRows = [...mock.getMap("messages").values()] as Array<{ msgId: string }>;
      expect(finalRows.map((r) => r.msgId)).toEqual(["WEB_TX_B2"]);
    } finally {
      endActiveWriteSession(tok2);
      activeTok = null;
    }
  });

  it("Round-6 (R5-2 / R5-5 / R5-7 / Section 3): 缺令牌拒绝、channel/status 配对、第三行重号、单调状态返回与条件删旧", async () => {
    const mock = installIndexedMockIDB({
      initialVersion: 5,
      seed: (stores) => {
        seedV5(stores, { indexes: ALL_MSG_INDEXES, migrated: true, clean: "1" });
        const contacts = stores.get("contacts") ?? { keyPath: "id", autoIncrement: true, seq: 1, data: new Map(), indexes: new Map() };
        contacts.data.set(1, { id: 1, name: "Bob", publicKey: "PK_B", fingerprint: FPR_B, verified: true, createdAt: 1 });
        contacts.seq = 1;
        stores.set("contacts", contacts);
      },
    });
    const tok = beginActiveWriteSession();
    try {
      const rowA = await webDbInvoke<{ id: number; msgId: string }>("message_add", {
        message: makeMsg({
          contactId: 1,
          direction: "out",
          body: "old-A",
          msgId: "R6_A",
          status: "failed",
          senderFpr: FPR_A,
          channel: "room",
          endpointId: "ep-1",
        }),
        expectedEpoch: "ep-1",
        expectedSessionToken: tok,
      });
      await webDbInvoke("message_add", {
        message: makeMsg({
          contactId: 1,
          direction: "out",
          body: "third-row",
          msgId: "R6_THIRD",
          status: "sent",
          senderFpr: FPR_A,
          channel: "room",
          endpointId: "ep-1",
        }),
        expectedEpoch: "ep-1",
        expectedSessionToken: tok,
      });
      const baseB = makeMsg({
        contactId: 1,
        direction: "out",
        body: "new-B",
        msgId: "R6_B",
        status: "sending",
        senderFpr: FPR_A,
        channel: "room",
        endpointId: "ep-1",
      });

      // 1. 缺失写会话令牌时破坏性替换与条件删除均拒绝
      await expect(
        webDbInvoke("message_replace", {
          oldId: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: baseB,
          expectedEpoch: "ep-1",
        }),
      ).rejects.toThrow(/写会话令牌/);
      await expect(
        webDbInvoke("message_delete_conditional", {
          id: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          expectedContactId: 1,
          expectedGroupId: null,
          expectedChannel: "room",
          expectedEndpointId: "ep-1",
          expectedEpoch: "ep-1",
        }),
      ).rejects.toThrow(/写会话令牌/);

      // 2. 四端一致 reason：非法 channel / 非法 (channel, status) 配对 / 第三行重复 msgId
      expect(
        await webDbInvoke("message_replace", {
          oldId: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...baseB, channel: "invalid-ch", endpointId: null },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ replaced: false, reason: "invalid_channel" });
      expect(
        await webDbInvoke("message_replace", {
          oldId: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...baseB, channel: "offline", status: "sending", endpointId: null },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ replaced: false, reason: "invalid_channel_status_pair" });
      expect(
        await webDbInvoke("message_replace", {
          oldId: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...baseB, channel: "relay", status: "local", endpointId: null },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ replaced: false, reason: "invalid_channel_status_pair" });
      expect(
        await webDbInvoke("message_replace", {
          oldId: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          replacement: { ...baseB, msgId: "R6_THIRD" },
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ replaced: false, reason: "duplicate_msg_id" });

      // 3. R5-5: message_set_status 单调拒绝 sent->failed、queued->sending，不存在返回 not_found
      const rowS = await webDbInvoke<{ id: number }>("message_add", {
        message: makeMsg({
          contactId: 1,
          direction: "out",
          body: "mono-s",
          msgId: "R6_MONO",
          status: "sending",
          senderFpr: FPR_A,
          channel: "relay",
        }),
        expectedEpoch: "ep-1",
        expectedSessionToken: tok,
      });
      expect(
        await webDbInvoke("message_set_status", { id: rowS.id, status: "queued", expectedEpoch: "ep-1", expectedSessionToken: tok }),
      ).toMatchObject({ updated: true, currentStatus: "queued", reason: null });
      expect(
        await webDbInvoke("message_set_status", { id: rowS.id, status: "sending", expectedEpoch: "ep-1", expectedSessionToken: tok }),
      ).toMatchObject({ updated: false, currentStatus: "queued", reason: "monotonic_rejected" });
      expect(
        await webDbInvoke("message_set_status", { id: rowS.id, status: "sent", expectedEpoch: "ep-1", expectedSessionToken: tok }),
      ).toMatchObject({ updated: true, currentStatus: "sent", reason: null });
      expect(
        await webDbInvoke("message_set_status", { id: rowS.id, status: "failed", expectedEpoch: "ep-1", expectedSessionToken: tok }),
      ).toMatchObject({ updated: false, currentStatus: "sent", reason: "monotonic_rejected" });
      expect(
        await webDbInvoke("message_set_status", { id: 999999, status: "failed", expectedEpoch: "ep-1", expectedSessionToken: tok }),
      ).toMatchObject({ updated: false, currentStatus: null, reason: "not_found" });

      // 4. R5-2: message_delete_conditional 拒绝端点/状态/msgId 不匹配，全匹配原子删除
      expect(
        await webDbInvoke("message_delete_conditional", {
          id: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          expectedContactId: 1,
          expectedGroupId: null,
          expectedChannel: "room",
          expectedEndpointId: "ep-2",
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ deleted: false, reason: "endpoint_mismatch" });
      expect(mock.getMap("messages").has(rowA.id)).toBe(true);
      expect(
        await webDbInvoke("message_delete_conditional", {
          id: rowA.id,
          expectedMsgId: "R6_A",
          expectedSenderFpr: FPR_A,
          allowedStatuses: ["failed"],
          expectedContactId: 1,
          expectedGroupId: null,
          expectedChannel: "room",
          expectedEndpointId: "ep-1",
          expectedEpoch: "ep-1",
          expectedSessionToken: tok,
        }),
      ).toMatchObject({ deleted: true, reason: null });
      expect(mock.getMap("messages").has(rowA.id)).toBe(false);
    } finally {
      endActiveWriteSession(tok);
    }
  });

  it("R6-7 & R6-10: unconditional write-session fence when NO active session exists + identical reason matrix & [REPLACE_ROLLED_BACK] across WebDB, Demo Mock, and MockTauriDb", async () => {
    const { mockInvoke, setMockFailNextReplaceRollback } = await import("../lib/mock");
    const { createMockTauriDb } = await import("./mockTauriDb");
    const { tauri } = await import("../lib/db");
    const mockIdb = installIndexedMockIDB();
    const tauriMock = createMockTauriDb();
    const FPR = "a".repeat(40);

    // 1. R6-10: 无任何活跃写会话时，db.ts / WebDB / Demo Mock / MockTauriDb 破坏性入口一律无条件拒绝！
    await expect(
      webDbInvoke("message_replace", {
        oldId: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        replacement: {
          contactId: 1,
          groupId: null,
          direction: "out",
          body: "b",
          msgId: "m2",
          blocks: [],
          signatureOk: true,
          status: "sending",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 1,
        },
      }),
    ).rejects.toThrow(/缺少活跃写会话令牌/);
    await expect(
      mockInvoke("message_replace", {
        oldId: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        replacement: {
          contactId: 1,
          groupId: null,
          direction: "out",
          body: "b",
          msgId: "m2",
          blocks: [],
          signatureOk: true,
          status: "sending",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 1,
        },
      }),
    ).rejects.toThrow(/缺少活跃写会话令牌/);
    await expect(
      tauriMock.invoke("message_replace", {
        oldId: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        replacement: {
          contactId: 1,
          groupId: null,
          direction: "out",
          body: "b",
          msgId: "m2",
          blocks: [],
          signatureOk: true,
          status: "sending",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 1,
        },
      }),
    ).rejects.toThrow(/缺少活跃写会话令牌/);
    await expect(
      mockInvoke("message_delete_conditional", {
        id: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        expectedContactId: 1,
        expectedGroupId: null,
        expectedChannel: "relay",
        expectedEndpointId: null,
      }),
    ).rejects.toThrow(/缺少活跃写会话令牌/);
    await expect(
      tauriMock.invoke("message_delete_conditional", {
        id: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        expectedContactId: 1,
        expectedGroupId: null,
        expectedChannel: "relay",
        expectedEndpointId: null,
      }),
    ).rejects.toThrow(/缺少活跃写会话令牌/);
    expect(() =>
      tauri.messageReplace({
        oldId: 1,
        expectedMsgId: "m1",
        expectedSenderFpr: FPR,
        allowedStatuses: ["failed"],
        replacement: {
          contactId: 1,
          groupId: null,
          direction: "out",
          body: "b",
          msgId: "m2",
          blocks: [],
          signatureOk: true,
          status: "sending",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 1,
        },
      }),
    ).toThrow(/缺少活跃写会话令牌/);

    // 2. R6-10 & R6-7: 开启合法写会话 -> 三端返回完全一致的 reason（invalid_channel / invalid_channel_status_pair）与 [REPLACE_ROLLED_BACK] 回滚保护
    const tok = beginActiveWriteSession();
    try {
      const cWeb = await webDbInvoke<{ id: number }>("contact_add", {
        contact: { id: 0, name: "Peer", publicKey: "PK", fingerprint: "b".repeat(40), verified: true, createdAt: 1 },
      });
      const wOld = await webDbInvoke<Message>("message_add", {
        message: {
          id: 0,
          contactId: cWeb.id,
          groupId: null,
          direction: "out",
          body: "A",
          msgId: "old-sym-1",
          blocks: [],
          signatureOk: true,
          status: "failed",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 10,
        },
      });
      const cMock = await mockInvoke<{ id: number }>("contact_add", {
        contact: { id: 0, name: "PeerMock", publicKey: "PK", fingerprint: "b".repeat(40), verified: true, createdAt: 1 },
      });
      const mOld = await mockInvoke<Message>("message_add", {
        message: {
          id: 0,
          contactId: cMock.id,
          groupId: null,
          direction: "out",
          body: "A",
          msgId: "old-sym-1",
          blocks: [],
          signatureOk: true,
          status: "failed",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 10,
        },
      });
      const cTauri = (await tauriMock.invoke("contact_add", {
        contact: { id: 0, name: "PeerTauri", publicKey: "PK", fingerprint: "b".repeat(40), verified: true, createdAt: 1 },
      })) as { id: number };
      const tOld = (await tauriMock.invoke("message_add", {
        message: {
          id: 0,
          contactId: cTauri.id,
          groupId: null,
          direction: "out",
          body: "A",
          msgId: "old-sym-1",
          blocks: [],
          signatureOk: true,
          status: "failed",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 10,
        },
      })) as Message;

      const vectors: Array<{ label: string; channel: string | null; status: "sending" | "local"; expectedReason: string }> = [
        { label: "invalid_channel", channel: "bogus", status: "sending", expectedReason: "invalid_channel" },
        { label: "offline+sending", channel: "offline", status: "sending", expectedReason: "invalid_channel_status_pair" },
        { label: "relay+local", channel: "relay", status: "local", expectedReason: "invalid_channel_status_pair" },
      ];
      for (const v of vectors) {
        const makePayload = (oldRow: Message, contactId: number) => ({
          oldId: oldRow.id,
          expectedMsgId: oldRow.msgId,
          expectedSenderFpr: FPR,
          allowedStatuses: ["failed"],
          expectedSessionToken: tok,
          replacement: {
            contactId,
            groupId: null,
            direction: "out",
            body: "B",
            msgId: `new-${v.label}`,
            blocks: [],
            signatureOk: true,
            status: v.status,
            senderFpr: FPR,
            channel: v.channel,
            endpointId: null,
            createdAt: 11,
          },
        });
        const rWeb = await webDbInvoke<{ replaced: boolean; reason: string }>("message_replace", makePayload(wOld, cWeb.id));
        const rMock = await mockInvoke<{ replaced: boolean; reason: string }>("message_replace", makePayload(mOld, cMock.id));
        const rTauri = (await tauriMock.invoke("message_replace", makePayload(tOld, cTauri.id))) as { replaced: boolean; reason: string };
        expect(rWeb.replaced).toBe(false);
        expect(rMock.replaced).toBe(false);
        expect(rTauri.replaced).toBe(false);
        expect(rWeb.reason).toBe(v.expectedReason);
        expect(rMock.reason).toBe(v.expectedReason);
        expect(rTauri.reason).toBe(v.expectedReason);
      }

      // 3. R6-7: Demo Mock 与 MockTauriDb 真实事务回滚统一抛出 [REPLACE_ROLLED_BACK] 且原行 A 完好留存、新行 B 不存在
      setMockFailNextReplaceRollback("模拟 Mock 删后插入回滚");
      await expect(
        mockInvoke("message_replace", {
          oldId: mOld.id,
          expectedMsgId: mOld.msgId,
          expectedSenderFpr: FPR,
          allowedStatuses: ["failed"],
          expectedSessionToken: tok,
          replacement: {
            contactId: cMock.id,
            groupId: null,
            direction: "out",
            body: "B",
            msgId: "mock-rb-B",
            blocks: [],
            signatureOk: true,
            status: "sending",
            senderFpr: FPR,
            channel: "relay",
            endpointId: null,
            createdAt: 12,
          },
        }),
      ).rejects.toThrow(/^\[REPLACE_ROLLED_BACK\]/);
      const mockMsgsAfter = await mockInvoke<Message[]>("messages_list", { contactId: cMock.id });
      expect(mockMsgsAfter.some((x) => x.id === mOld.id)).toBe(true);
      expect(mockMsgsAfter.some((x) => x.msgId === "mock-rb-B")).toBe(false);

      tauriMock.db.failNextReplaceRollback = "模拟 MockTauriDb 删后插入回滚";
      await expect(
        tauriMock.invoke("message_replace", {
          oldId: tOld.id,
          expectedMsgId: tOld.msgId,
          expectedSenderFpr: FPR,
          allowedStatuses: ["failed"],
          expectedSessionToken: tok,
          replacement: {
            contactId: cTauri.id,
            groupId: null,
            direction: "out",
            body: "B",
            msgId: "tauri-rb-B",
            blocks: [],
            signatureOk: true,
            status: "sending",
            senderFpr: FPR,
            channel: "relay",
            endpointId: null,
            createdAt: 12,
          },
        }),
      ).rejects.toThrow(/^\[REPLACE_ROLLED_BACK\]/);
      expect(tauriMock.db.messages.some((x) => x.id === tOld.id)).toBe(true);
      expect(tauriMock.db.messages.some((x) => x.msgId === "tauri-rb-B")).toBe(false);
      // WebDB 同步验证原行仍在
      expect(mockIdb.getMap("messages").has(wOld.id)).toBe(true);
    } finally {
      endActiveWriteSession(tok);
    }
  });

  it("R6-10: message_add & message_add_if_absent enforce symmetric explicit contract across WebDB, Demo Mock, and MockTauriDb (preserving inbound local+relay/room)", async () => {
    installMockIndexedDB();
    resetWebDbConnection();
    const { mockInvoke } = await import("../lib/mock");
    const { createMockTauriDb } = await import("./mockTauriDb");
    const tauriMock = createMockTauriDb();

    const FPR = "c".repeat(40);
    const tok = beginActiveWriteSession();
    try {
      const cWeb = await webDbInvoke<{ id: number }>("contact_add", {
        contact: { name: "Bob", publicKey: "PK", fingerprint: FPR, verified: false, createdAt: 1 },
        expectedSessionToken: tok,
      });
      const cMock = await mockInvoke<{ id: number }>("contact_add", {
        contact: { name: "Bob", publicKey: "PK", fingerprint: FPR, verified: false, createdAt: 1 },
      });
      const cTauri = (await tauriMock.invoke("contact_add", {
        contact: { name: "Bob", publicKey: "PK", fingerprint: FPR, verified: false, createdAt: 1 },
        expectedSessionToken: tok,
      })) as { id: number };

      const invokeAll = async (
        cmd: "message_add" | "message_add_if_absent",
        patch: Record<string, unknown>,
      ) => {
        const makeMsg = (cid: number) => ({
          contactId: cid,
          groupId: null,
          direction: "out",
          body: "hello",
          msgId: `add-c-${Math.random().toString(36).slice(2)}`,
          blocks: [],
          signatureOk: true,
          status: "sent",
          senderFpr: FPR,
          channel: "relay",
          endpointId: null,
          createdAt: 100,
          ...patch,
        });
        return [
          webDbInvoke(cmd, { message: makeMsg(cWeb.id), expectedSessionToken: tok }),
          mockInvoke(cmd, { message: makeMsg(cMock.id) }),
          tauriMock.invoke(cmd, { message: makeMsg(cTauri.id), expectedSessionToken: tok }),
        ] as const;
      };

      const invalidCases: Array<{ label: string; patch: Record<string, unknown>; errRe: RegExp }> = [
        { label: "invalid direction", patch: { direction: "sideways" }, errRe: /无效的消息方向/ },
        { label: "invalid channel", patch: { channel: "bogus" }, errRe: /无效的消息通道/ },
        { label: "invalid status", patch: { status: "bogus" }, errRe: /无效的消息状态/ },
        { label: "non-string endpointId (number)", patch: { channel: "room", endpointId: 123 }, errRe: /无效的 endpointId 类型/ },
        { label: "non-string endpointId (object)", patch: { channel: "room", endpointId: { id: "ep-1" } }, errRe: /无效的 endpointId 类型/ },
        { label: "non-string endpointId (boolean)", patch: { channel: "relay", endpointId: true }, errRe: /无效的 endpointId 类型/ },
        { label: "relay + endpointId", patch: { channel: "relay", endpointId: "ep-bad" }, errRe: /非 room 通道禁止写入非空 endpointId/ },
        { label: "offline + endpointId", patch: { channel: "offline", endpointId: "ep-bad" }, errRe: /非 room 通道禁止写入非空 endpointId/ },
        { label: "null + endpointId", patch: { channel: null, endpointId: "ep-bad" }, errRe: /非 room 通道禁止写入非空 endpointId/ },
        // All 4 forbidden outbound (channel, status) pairs
        { label: "out offline + sending", patch: { direction: "out", channel: "offline", status: "sending" }, errRe: /非法的出站通道与状态配对/ },
        { label: "out offline + queued", patch: { direction: "out", channel: "offline", status: "queued" }, errRe: /非法的出站通道与状态配对/ },
        { label: "out null + sending", patch: { direction: "out", channel: null, status: "sending" }, errRe: /非法的出站通道与状态配对/ },
        { label: "out null + queued", patch: { direction: "out", channel: null, status: "queued" }, errRe: /非法的出站通道与状态配对/ },
        // All 4 forbidden inbound statuses
        { label: "in sending", patch: { direction: "in", channel: "relay", status: "sending" }, errRe: /入站消息不允许状态/ },
        { label: "in queued", patch: { direction: "in", channel: "relay", status: "queued" }, errRe: /入站消息不允许状态/ },
        { label: "in failed", patch: { direction: "in", channel: "room", endpointId: "ep-1", status: "failed" }, errRe: /入站消息不允许状态/ },
        { label: "in partial", patch: { direction: "in", channel: "room", endpointId: "ep-1", status: "partial" }, errRe: /入站消息不允许状态/ },
      ];

      for (const c of invalidCases) {
        for (const cmd of ["message_add", "message_add_if_absent"] as const) {
          const [pWeb, pMock, pTauri] = await invokeAll(cmd, c.patch);
          await expect(pWeb, `webDb ${cmd} ${c.label}`).rejects.toThrow(c.errRe);
          await expect(pMock, `mock ${cmd} ${c.label}`).rejects.toThrow(c.errRe);
          await expect(pTauri, `mockTauri ${cmd} ${c.label}`).rejects.toThrow(c.errRe);
        }
      }

      // Non-string endpointId MUST also be rejected on message_replace & message_delete_conditional across all 3 TS backends
      const makeSeed = (cid: number) => ({
        contactId: cid,
        groupId: null,
        direction: "out",
        body: "seed-ep-type",
        msgId: `seed-ep-${Math.random().toString(36).slice(2)}`,
        blocks: [],
        signatureOk: true,
        status: "failed",
        senderFpr: FPR,
        channel: "room",
        endpointId: "ep-room-1",
        createdAt: 100,
      });
      const seedWeb = await webDbInvoke<Message>("message_add", { message: makeSeed(cWeb.id), expectedSessionToken: tok });
      const seedMock = await mockInvoke<Message>("message_add", { message: makeSeed(cMock.id) });
      const seedTauri = (await tauriMock.invoke("message_add", { message: makeSeed(cTauri.id), expectedSessionToken: tok })) as Message;
      for (const badEp of [42, { id: "ep" }] as unknown[]) {
        await expect(
          webDbInvoke("message_replace", {
            oldId: seedWeb.id,
            expectedMsgId: seedWeb.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            replacement: { ...makeSeed(cWeb.id), msgId: `new-w-${Math.random()}`, status: "sending", endpointId: badEp },
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 endpointId 类型/);
        await expect(
          mockInvoke("message_replace", {
            oldId: seedMock.id,
            expectedMsgId: seedMock.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            replacement: { ...makeSeed(cMock.id), msgId: `new-m-${Math.random()}`, status: "sending", endpointId: badEp },
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 endpointId 类型/);
        await expect(
          tauriMock.invoke("message_replace", {
            oldId: seedTauri.id,
            expectedMsgId: seedTauri.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            replacement: { ...makeSeed(cTauri.id), msgId: `new-t-${Math.random()}`, status: "sending", endpointId: badEp },
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 endpointId 类型/);
        await expect(
          webDbInvoke("message_delete_conditional", {
            id: seedWeb.id,
            expectedContactId: cWeb.id,
            expectedGroupId: null,
            expectedMsgId: seedWeb.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            expectedChannel: "room",
            expectedEndpointId: badEp,
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 expectedEndpointId 类型/);
        await expect(
          mockInvoke("message_delete_conditional", {
            id: seedMock.id,
            expectedContactId: cMock.id,
            expectedGroupId: null,
            expectedMsgId: seedMock.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            expectedChannel: "room",
            expectedEndpointId: badEp,
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 expectedEndpointId 类型/);
        await expect(
          tauriMock.invoke("message_delete_conditional", {
            id: seedTauri.id,
            expectedContactId: cTauri.id,
            expectedGroupId: null,
            expectedMsgId: seedTauri.msgId,
            expectedSenderFpr: FPR,
            allowedStatuses: ["failed"],
            expectedChannel: "room",
            expectedEndpointId: badEp,
            expectedSessionToken: tok,
          }),
        ).rejects.toThrow(/无效的 expectedEndpointId 类型/);
      }

      // Positive cases: ALL 4 legitimate inbound local combos (relay, room+ep, offline, null) MUST succeed on BOTH message_add AND message_add_if_absent!
      const validInbound: Array<{ channel: string | null; endpointId: string | null }> = [
        { channel: "relay", endpointId: null },
        { channel: "room", endpointId: "ep-room-1" },
        { channel: "offline", endpointId: null },
        { channel: null, endpointId: null },
      ];
      for (const v of validInbound) {
        const [pWeb, pMock, pTauri] = await invokeAll("message_add", {
          direction: "in",
          status: "local",
          channel: v.channel,
          endpointId: v.endpointId,
        });
        const [rWeb, rMock, rTauri] = (await Promise.all([pWeb, pMock, pTauri])) as [Message, Message, Message];
        expect(rWeb.channel).toBe(v.channel);
        expect(rWeb.endpointId).toBe(v.endpointId);
        expect(rMock.channel).toBe(v.channel);
        expect(rMock.endpointId).toBe(v.endpointId);
        expect(rTauri.channel).toBe(v.channel);
        expect(rTauri.endpointId).toBe(v.endpointId);

        const [pWebI, pMockI, pTauriI] = await invokeAll("message_add_if_absent", {
          direction: "in",
          status: "local",
          channel: v.channel,
          endpointId: v.endpointId,
        });
        const [rWebI, rMockI, rTauriI] = (await Promise.all([pWebI, pMockI, pTauriI])) as [
          { inserted: boolean; message: Message },
          { inserted: boolean; message: Message },
          { inserted: boolean; message: Message },
        ];
        expect(rWebI.inserted).toBe(true);
        expect(rWebI.message.channel).toBe(v.channel);
        expect(rWebI.message.endpointId).toBe(v.endpointId);
        expect(rMockI.inserted).toBe(true);
        expect(rMockI.message.channel).toBe(v.channel);
        expect(rMockI.message.endpointId).toBe(v.endpointId);
        expect(rTauriI.inserted).toBe(true);
        expect(rTauriI.message.channel).toBe(v.channel);
        expect(rTauriI.message.endpointId).toBe(v.endpointId);
      }
    } finally {
      endActiveWriteSession(tok);
    }
  });
});
