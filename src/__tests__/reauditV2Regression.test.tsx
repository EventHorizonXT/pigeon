// @vitest-environment jsdom
// GPT-6.3 Astra 二次复审全量专项回归测试：
// 覆盖 4 项 NEW-P0、5 项 NEW-P1、2 项 NEW-P2、2 项 STILL OPEN 及关键 PARTIAL 故障注入与真实升级迁移路径
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, act, waitFor, cleanup } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

let activeMock = createMockTauriDb();
let invokeInterceptor:
  | ((
      cmd: string,
      args: Record<string, unknown> | undefined,
      next: (c: string, a?: Record<string, unknown>) => Promise<unknown>,
    ) => Promise<unknown>)
  | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    invokeInterceptor ? invokeInterceptor(cmd, args, activeMock.invoke) : activeMock.invoke(cmd, args),
}));

import * as pgp from "../lib/pgp";
import { sha256 } from "../lib/pq";
import {
  b64,
  buildSignedBundle,
  createKeyring,
  protectKeyring,
  toHex,
  unprotectKeyring,
} from "../lib/bundle";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { splitMessage, randomMsgId } from "../lib/envelope";
import {
  LOCAL_ENC_PREFIX,
  deriveLocalDek,
  encryptLocalAttachmentChunk,
  encryptLocalString,
  streamDecryptLocalAttachment,
  LocalAttachmentIntegrityError,
  LocalCryptoUnavailableError,
} from "../lib/localCrypto";
import {
  FILE_CHUNK_SIZE,
  deriveLocalStorageId,
  encodeAttachmentMessage,
  encryptFileChunk,
  formatOfflineStreamChunk,
  formatOfflineStreamHeader,
  generateFileId,
  generateFileKey,
  parseAttachmentMessage,
  type FileChunkPayload,
  type FileManifestPayload,
} from "../lib/fileTransfer";
import {
  FAILED_UNLOCK_COUNT_KEY,
  FAILED_WIPE_LIMIT_KEY,
  WIPE_VERIFIER_KEY,
  createWipeVerifier,
} from "../lib/wipeProtection";
import {
  DatabaseUpgradeBlockedError,
  onWebDbVersionChange,
  resetWebDbConnection,
  webDbInvoke,
} from "../lib/webDb";
import { RoomClient, probeRoomEndpoint } from "../lib/roomClient";
import { StoreProvider, useStore } from "../lib/store";
import { RoomEngine, MemoryRoomStore, parseRoomConfig } from "../../pigeon-room/core/src/index";

/** 轻量 IndexedDB 内存模拟（支持版本号升级、onblocked 与 onversionchange 故障注入） */
function installContractMockIndexedDB(opts?: {
  initialVersion?: number;
  seedLegacy?: (stores: Map<string, Map<IDBValidKey, unknown>>) => void;
  triggerBlocked?: boolean;
}) {
  const stores = new Map<string, Map<IDBValidKey, unknown>>();
  let currentVersion = opts?.initialVersion ?? 0;
  const openDbs: Array<{ onversionchange: ((ev: Event) => void) | null; closed: boolean; close: () => void }> = [];

  if (opts?.seedLegacy) {
    opts.seedLegacy(stores);
  }

  const makeReq = <T,>(exec: () => T): IDBRequest<T> => {
    const req = {
      result: undefined as unknown as T,
      error: null as DOMException | null,
      onsuccess: null as ((ev: Event) => void) | null,
      onerror: null as ((ev: Event) => void) | null,
    };
    queueMicrotask(() => {
      try {
        req.result = exec();
        req.onsuccess?.(new Event("success"));
      } catch (e) {
        req.error = (e instanceof Error ? e : new Error(String(e))) as unknown as DOMException;
        req.onerror?.(new Event("error"));
      }
    });
    return req as unknown as IDBRequest<T>;
  };

  const getStoreData = (name: string) => {
    if (!stores.has(name)) stores.set(name, new Map());
    return stores.get(name)!;
  };

  const makeStoreApi = (name: string, autoInc: boolean) => {
    let seq = 0;
    return {
      indexNames: { contains: () => false },
      createIndex: () => ({}),
      get: (k: IDBValidKey) => makeReq(() => getStoreData(name).get(k)),
      getAll: () => makeReq(() => [...getStoreData(name).values()]),
      getAllKeys: () => makeReq(() => [...getStoreData(name).keys()]),
      put: (val: Record<string, unknown>, key?: IDBValidKey) =>
        makeReq(() => {
          const map = getStoreData(name);
          const k =
            key ??
            (val.id as IDBValidKey) ??
            (val.key as IDBValidKey) ??
            (val.msgId as IDBValidKey) ??
            (val.storageId as IDBValidKey) ??
            (val.fileId as IDBValidKey);
          map.set(k, structuredClone(val));
          return k;
        }),
      add: (val: Record<string, unknown>) =>
        makeReq(() => {
          const map = getStoreData(name);
          const id = autoInc ? ++seq : (val.id as number);
          const copy = { ...structuredClone(val), id };
          map.set(id, copy);
          return id;
        }),
      delete: (k: IDBValidKey) =>
        makeReq(() => {
          getStoreData(name).delete(k);
          return undefined;
        }),
      clear: () =>
        makeReq(() => {
          getStoreData(name).clear();
          return undefined;
        }),
      openCursor: () => {
        const req = {
          result: null as unknown,
          error: null as DOMException | null,
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
        };
        const entries = [...getStoreData(name).entries()];
        let idx = 0;
        const advance = () => {
          queueMicrotask(() => {
            if (idx >= entries.length) {
              req.result = null;
              req.onsuccess?.(new Event("success"));
              return;
            }
            const [k, v] = entries[idx++];
            req.result = {
              key: k,
              value: structuredClone(v),
              continue: () => advance(),
            };
            req.onsuccess?.(new Event("success"));
          });
        };
        advance();
        return req as unknown as IDBRequest<IDBCursorWithValue | null>;
      },
    };
  };

  const makeDbHandle = () => {
    const handle = {
      closed: false,
      onversionchange: null as ((ev: Event) => void) | null,
      objectStoreNames: {
        contains: (n: string) => stores.has(n),
      },
      createObjectStore: (n: string) => {
        getStoreData(n);
        return makeStoreApi(n, n === "contacts" || n === "messages");
      },
      transaction: (names: string | string[]) => {
        const tx = {
          error: null as DOMException | null,
          oncomplete: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onabort: null as ((ev: Event) => void) | null,
          objectStore: (n: string) => makeStoreApi(n, n === "contacts" || n === "messages"),
          abort: () => {
            tx.onabort?.(new Event("abort"));
          },
        };
        void names;
        setTimeout(() => tx.oncomplete?.(new Event("complete")), 0);
        return tx;
      },
      close: () => {
        handle.closed = true;
      },
    };
    openDbs.push(handle);
    return handle;
  };

  const mockIdb = {
    open: (_name: string, version?: number) => {
      const req = {
        result: null as unknown,
        error: null as DOMException | null,
        transaction: null as unknown,
        onupgradeneeded: null as ((ev: IDBVersionChangeEvent) => void) | null,
        onsuccess: null as ((ev: Event) => void) | null,
        onerror: null as ((ev: Event) => void) | null,
        onblocked: null as ((ev: Event) => void) | null,
      };
      queueMicrotask(() => {
        if (opts?.triggerBlocked) {
          req.onblocked?.(new Event("blocked"));
          return;
        }
        const handle = makeDbHandle();
        req.result = handle;
        const targetVer = version ?? 1;
        if (targetVer > currentVersion) {
          const oldVer = currentVersion;
          currentVersion = targetVer;
          req.transaction = handle.transaction([...stores.keys()]);
          req.onupgradeneeded?.({ oldVersion: oldVer, newVersion: targetVer } as IDBVersionChangeEvent);
        }
        req.onsuccess?.(new Event("success"));
      });
      return req;
    },
    deleteDatabase: () =>
      makeReq(() => {
        stores.clear();
        currentVersion = 0;
        return undefined;
      }),
  };

  Object.defineProperty(globalThis, "indexedDB", { value: mockIdb, configurable: true, writable: true });
  return {
    stores,
    fireVersionChange: () => {
      for (const h of openDbs) h.onversionchange?.(new Event("versionchange"));
    },
    openDbs,
  };
}

async function mountStore(props?: { roomFetch?: typeof fetch; allowInsecureRoomUrls?: boolean }) {
  let store!: ReturnType<typeof useStore>;
  function Probe() {
    store = useStore();
    return null;
  }
  const rendered = render(
    <StoreProvider roomFetch={props?.roomFetch} allowInsecureRoomUrls={props?.allowInsecureRoomUrls}>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(store.ready).toBe(true));
  return { ...rendered, getStore: () => store };
}

describe("GPT-6.3 Astra 二次复审全量专项回归", () => {
  beforeEach(async () => {
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
    activeMock = createMockTauriDb();
    invokeInterceptor = null;
    pgp.lockIdentity();
    localStorage.clear();
    await resetWebDbConnection();
  });

  afterEach(async () => {
    invokeInterceptor = null;
    cleanup();
    pgp.lockIdentity();
    await resetWebDbConnection();
  });

  it("NEW-P0-01: 旧版 v26.12.15 存量附件升级不被误删，解锁后自动校验迁移至 PGA2，损坏旧附件原地保留不删除", async () => {
    // 1. Web IndexedDB v2 -> v4 真实升级迁移：v2 附件记录缺少 verified 字段
    const legacyPlain = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]);
    const legacyId = "abcdef0123456789abcdef0123456789";
    installContractMockIndexedDB({
      initialVersion: 2,
      seedLegacy: (stores) => {
        const meta = new Map<IDBValidKey, unknown>();
        // v26.12.15 风格记录：没有 verified 字段
        meta.set(legacyId, {
          fileId: legacyId,
          size: legacyPlain.byteLength,
          totalChunks: 1,
          chunkSizes: [legacyPlain.byteLength],
          createdAt: 100,
        });
        stores.set("attachments", meta);
        const chunks = new Map<IDBValidKey, unknown>();
        chunks.set(`${legacyId}:0`, { key: `${legacyId}:0`, fileId: legacyId, index: 0, data: legacyPlain });
        stores.set("attachment_chunks", chunks);
      },
    });

    const beforeCleanup = await webDbInvoke<{ exists: boolean; verified: boolean; legacy?: boolean }>("attachment_info", {
      fileId: legacyId,
    });
    expect(beforeCleanup).toMatchObject({ exists: true, verified: true, legacy: true });
    // 清理未校验临时文件绝不能删除旧版 v26.12.15 存量附件！
    const removed = await webDbInvoke<number>("attachment_cleanup_unverified", { keepStorageIds: [] });
    expect(removed).toBe(0);
    const afterCleanup = await webDbInvoke<{ exists: boolean; verified: boolean; legacy?: boolean }>("attachment_info", {
      fileId: legacyId,
    });
    expect(afterCleanup).toMatchObject({ exists: true, verified: true, legacy: true });

    // 2. StoreProvider 解锁自动迁移：合法旧附件迁入 PGA2 并移除旧明文槽，损坏旧附件保留不动
    const alicePgp = await pgp.generateIdentity({ name: "Alice", email: "alice@example.com", passphrase: "Pass#123" });
    const aliceKr = createKeyring();
    const aliceDek = deriveLocalDek(aliceKr);
    const protectedPq = await protectKeyring(aliceKr, "Pass#123");
    activeMock.db.identity = {
      name: "Alice",
      email: "alice@example.com",
      publicKey: alicePgp.publicKey,
      privateKey: alicePgp.privateKey,
      fingerprint: alicePgp.fingerprint,
      curve: "curve25519",
      hasPassphrase: true,
      pqKeys: protectedPq,
      createdAt: Date.now(),
    };
    activeMock.db.workspaceEpoch = "ep-legacy-upgrade";
    activeMock.db.contacts.push({
      id: 1,
      name: "Bob",
      publicKey: alicePgp.publicKey,
      fingerprint: "b".repeat(40),
      verified: true,
      createdAt: Date.now(),
    });

    const goodPlain = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const goodSha = toHex(sha256(goodPlain));
    const goodFid = "aaaa1111bbbb2222cccc3333dddd4444";
    // 模拟旧版 v26.12.15 存量明文附件（既不在 attVerified 也不在 attUnverified）
    activeMock.db.attFiles.set(goodFid, goodPlain);
    activeMock.db.messages.push({
      id: 1,
      contactId: 1,
      groupId: null,
      senderFpr: "b".repeat(40),
      direction: "in",
      body: encodeAttachmentMessage({
        fileId: goodFid,
        storageId: goodFid,
        name: "legacy.bin",
        mime: "application/octet-stream",
        size: goodPlain.byteLength,
        sha256: goodSha,
        totalChunks: 1,
      }),
      blocks: [],
      msgId: "MSG-LEG-1",
      signatureOk: true,
      status: "local",
      createdAt: 1000,
    });

    // 另一条 SHA 不匹配的损坏旧附件：迁移不得删除它
    const badFid = "eeee5555ffff6666aaaa7777bbbb8888";
    activeMock.db.attFiles.set(badFid, new Uint8Array([99, 98, 97]));
    activeMock.db.messages.push({
      id: 2,
      contactId: 1,
      groupId: null,
      senderFpr: "b".repeat(40),
      direction: "in",
      body: encodeAttachmentMessage({
        fileId: badFid,
        storageId: badFid,
        name: "corrupt.bin",
        mime: "application/octet-stream",
        size: 3,
        sha256: "0".repeat(64),
        totalChunks: 1,
      }),
      blocks: [],
      msgId: "MSG-LEG-2",
      signatureOk: true,
      status: "local",
      createdAt: 1001,
    });

    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().unlock("Pass#123");
    });

    // 合法旧附件已平滑迁入 PGA2 新槽，旧明文槽已移除，内容逐字节还原无误
    const msgs = getStore().messages["1"] ?? [];
    const goodDesc = parseAttachmentMessage(msgs.find((m) => m.msgId === "MSG-LEG-1")?.body ?? "");
    expect(goodDesc).not.toBeNull();
    expect(goodDesc!.storageId).toBeTruthy();
    expect(goodDesc!.storageId).not.toBe(goodFid);
    expect(activeMock.db.attFiles.has(goodFid)).toBe(false);
    const migratedRaw = activeMock.db.attFiles.get(goodDesc!.storageId!)!;
    expect(String.fromCharCode(...migratedRaw.subarray(0, 4))).toBe("PGA2");
    expect(activeMock.db.attVerified.has(goodDesc!.storageId!)).toBe(true);
    const decryptedParts: Uint8Array[] = [];
    await streamDecryptLocalAttachment(
      goodDesc!.storageId!,
      aliceDek,
      async (off, len) => ({
        bytes: migratedRaw.subarray(off, Math.min(migratedRaw.byteLength, off + len)),
        totalSize: migratedRaw.byteLength,
        eof: off + len >= migratedRaw.byteLength,
      }),
      (plain) => {
        decryptedParts.push(new Uint8Array(plain));
      },
      { requireEncrypted: true, expectedPlainSize: goodPlain.byteLength, expectedSha256: goodSha },
    );
    expect([...decryptedParts[0]]).toEqual([...goodPlain]);

    // 损坏旧附件未被删除，依然保留在原位
    expect(activeMock.db.attFiles.has(badFid)).toBe(true);
  }, 60000);

  it("NEW-P0-02 & NEW-P1-05: 锁屏竞态写入附件密钥 fail-closed 绝不明文落盘；PGA2 截断或魔数篡改严格抛错", async () => {
    // 1. encryptLocalString / encryptLocalAttachmentChunk 缺失 DEK 必须 fail-closed 抛错
    expect(() => encryptLocalString(null, "secret")).toThrow(LocalCryptoUnavailableError);
    expect(() => encryptLocalAttachmentChunk(null, "s", 0, new Uint8Array([1, 2]), 1)).toThrow(LocalCryptoUnavailableError);

    // 2. PGA2 整帧截断与魔数篡改均必须抛 LocalAttachmentIntegrityError
    const dek = new Uint8Array(32).fill(7);
    const sid = "pga2-integrity-slot";
    const f0 = encryptLocalAttachmentChunk(dek, sid, 0, new Uint8Array([1, 2, 3]), 2);
    const f1 = encryptLocalAttachmentChunk(dek, sid, 1, new Uint8Array([4, 5, 6]), 2);
    expect(String.fromCharCode(...f0.subarray(0, 4))).toBe("PGA2");

    // 2a. 丢弃第 2 帧（仅剩 3 字节，缺少 isFinal 帧）→ 严格拒收
    await expect(
      streamDecryptLocalAttachment(
        sid,
        dek,
        async (off, len) => ({ bytes: f0.subarray(off, Math.min(f0.byteLength, off + len)), totalSize: f0.byteLength, eof: true }),
        () => {},
        { requireEncrypted: true },
      ),
    ).rejects.toThrow(LocalAttachmentIntegrityError);

    // 2b. 篡改魔数 PGA2 -> XXXX（以前会回退为明文透传密文！）→ 严格拒收
    const tampered = new Uint8Array(f0.byteLength + f1.byteLength);
    tampered.set(f0, 0);
    tampered.set(f1, f0.byteLength);
    tampered[0] = 0x58; // 'X'
    await expect(
      streamDecryptLocalAttachment(
        sid,
        dek,
        async (off, len) => ({
          bytes: tampered.subarray(off, Math.min(tampered.byteLength, off + len)),
          totalSize: tampered.byteLength,
          eof: true,
        }),
        () => {},
        { requireEncrypted: true },
      ),
    ).rejects.toThrow(LocalAttachmentIntegrityError);

    // 3. 故障注入：在 attachment_put_chunk 期间触发 lock() → file_transfer_upsert 绝不能以明文写入 fileKeyB64
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "AlicePass#1", curve: "curve25519" });
    });
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "bob@example.com" });
    const bobKr = createKeyring();
    const bobBundle = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKr },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, bobPgp.privateKey, ""),
    );
    const aliceKr = await unprotectKeyring(activeMock.db.identity!.pqKeys!, "AlicePass#1");
    const aliceBundle = await buildSignedBundle(
      {
        pgpPublic: activeMock.db.identity!.publicKey,
        pgpFpr: activeMock.db.identity!.fingerprint,
        keyring: aliceKr,
      },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, activeMock.db.identity!.privateKey, "AlicePass#1"),
    );
    let bobCid = 0;
    await act(async () => {
      const c = await getStore().addContactFromKey(JSON.stringify(bobBundle), "Bob");
      bobCid = c.id;
    });

    const data = new Uint8Array(FILE_CHUNK_SIZE + 128).fill(0x5a);
    const fid = generateFileId();
    const fkey = generateFileKey();
    const fkeyB64 = b64(fkey);
    const fileSha = toHex(sha256(data));
    const sealText = (text: string) => {
      const mid = randomMsgId();
      const s = sealV2(
        text,
        { fpr: bobPgp.fingerprint, keyring: bobKr },
        [{ fpr: activeMock.db.identity!.fingerprint, bundle: aliceBundle }],
        { bundle: bobBundle, ctx: { msgId: mid, recipients: [activeMock.db.identity!.fingerprint] } },
      );
      return splitMessage(sealToBytes(s), { msgId: mid }).map((blk) => blk.text).join("\n\n");
    };
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fid,
      name: "secret.bin",
      mime: "application/octet-stream",
      size: data.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: fkeyB64,
    };
    const enc0 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(0, FILE_CHUNK_SIZE) });
    const c0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 0, totalChunks: 2, nonceB64: enc0.nonceB64, ctB64: enc0.ctB64 };

    await act(async () => {
      await getStore().receivePaste(sealText(JSON.stringify(manifest)), bobCid);
    });

    // 注入：落盘分片时瞬间触发 lock()
    let lockedOnce = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && !lockedOnce) {
        lockedOnce = true;
        getStore().lock();
      }
      return next(cmd, args);
    };

    await act(async () => {
      await getStore().receivePaste(sealText(JSON.stringify(c0)), bobCid).catch(() => {});
    });

    // 无论持久化表是否更新，严禁任何记录中出现明文 fileKeyB64
    for (const row of activeMock.db.fileTransfers.values()) {
      expect(row.payload.startsWith(LOCAL_ENC_PREFIX)).toBe(true);
      expect(row.payload).not.toContain(fkeyB64);
    }
  }, 60000);

  it("NEW-P0-03 & P0-02: unlock 与 rotateKeys 尾部竞态期间触发 lock() 必须保持锁定态，绝不泄露解锁态或私钥", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "Pass#A1", curve: "curve25519" });
    });

    // 1. 注入 lock() 在 rotateKeys 的 identity_update_guarded 期间 → 必须保持锁定，绝不把解锁态或私钥重新挂回内存
    let firedRotateLock = false;
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "identity_update_guarded" && !firedRotateLock) {
        firedRotateLock = true;
        getStore().lock();
      }
      return res;
    };
    await act(async () => {
      await getStore().rotateKeys().catch(() => {});
    });
    expect(firedRotateLock).toBe(true);
    expect(getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(getStore().identity).toBeNull();

    // 2. 注入 lock() 在 unlock 的 failed_unlock_reset 期间 → 必须中止提交并保持完全锁定态
    let firedUnlockLock = false;
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "failed_unlock_reset" && !firedUnlockLock) {
        firedUnlockLock = true;
        getStore().lock();
      }
      return res;
    };
    await act(async () => {
      await expect(getStore().unlock("Pass#A1")).rejects.toThrow();
    });
    expect(firedUnlockLock).toBe(true);
    expect(getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(getStore().identity).toBeNull();
  }, 60000);

  it("NEW-P0-04: 解锁期 file_transfer_list 瞬时失败时跳过未校验清理，绝不误删在途分片", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "Pass#04", curve: "curve25519" });
    });
    const orphanSid = "inflight-transfer-slot-0001";
    activeMock.db.attChunks.set(`${orphanSid}:0`, new Uint8Array([1, 2, 3, 4]));
    act(() => getStore().lock());

    let failedOnce = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_list" && !failedOnce) {
        failedOnce = true;
        throw new Error("模拟数据库读取繁忙");
      }
      return next(cmd, args);
    };

    await act(async () => {
      await getStore().unlock("Pass#04");
    });
    expect(failedOnce).toBe(true);
    expect(getStore().unlocked).toBe(true);
    // 在途分片绝对不能被误清
    expect(activeMock.db.attChunks.has(`${orphanSid}:0`)).toBe(true);
  }, 60000);

  it("P0-01 & P0-03 & P0-05: 损坏 PGP 私钥不触发输错抹除；历史同口令碰撞解锁不误抹并自清；备份恢复失败零残留", async () => {
    // 1. P0-01: 损坏的 PGP 私钥 armor 绝不增加输错次数或触发误抹
    activeMock.db.identity = {
      name: "Alice",
      email: "alice@example.com",
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nCORRUPT\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nNOT_VALID_ARMOR_BODY\n-----END PGP PRIVATE KEY BLOCK-----",
      fingerprint: "a".repeat(40),
      curve: "curve25519",
      hasPassphrase: true,
      createdAt: Date.now(),
    };
    activeMock.db.workspaceEpoch = "ep-corrupt-pgp";
    activeMock.db.settings.set(FAILED_WIPE_LIMIT_KEY, "3");

    const ui1 = await mountStore();
    await act(async () => {
      await expect(ui1.getStore().unlock("AnyPass#1")).rejects.toThrow();
      await expect(ui1.getStore().unlock("AnyPass#1")).rejects.toThrow();
      await expect(ui1.getStore().unlock("AnyPass#1")).rejects.toThrow();
    });
    expect(activeMock.db.identity).not.toBeNull();
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");
    ui1.unmount();

    // 2. P0-03: 历史同口令碰撞（wipe_verifier == 主口令）输入主口令应正常解锁而非抹除，并清理冲突校验器
    activeMock.reset();
    pgp.lockIdentity();
    const ui2 = await mountStore();
    await act(async () => {
      await ui2.getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "SameSecret#9", curve: "curve25519" });
    });
    const collidingVerifier = await createWipeVerifier("SameSecret#9");
    activeMock.db.settings.set(WIPE_VERIFIER_KEY, collidingVerifier);
    act(() => ui2.getStore().lock());

    await act(async () => {
      await ui2.getStore().unlock("SameSecret#9");
    });
    expect(ui2.getStore().unlocked).toBe(true);
    expect(ui2.getStore().identity?.name).toBe("Alice");
    expect(activeMock.db.settings.get(WIPE_VERIFIER_KEY)).toBe("");

    // 3. P0-05: 完整备份恢复期间 restore_full_backup_atomic 失败，不残留部分数据且私钥保持锁定
    let backupText = "";
    await act(async () => {
      backupText = await ui2.getStore().exportFullBackup("BakPass#99");
    });
    ui2.unmount();

    activeMock.reset();
    pgp.lockIdentity();
    const ui3 = await mountStore();
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "restore_full_backup_atomic") {
        throw new Error("模拟磁盘满事务回滚");
      }
      return next(cmd, args);
    };
    await act(async () => {
      await expect(ui3.getStore().importFullBackup(backupText, "BakPass#99", "SameSecret#9")).rejects.toThrow("模拟磁盘满");
    });
    expect(activeMock.db.identity).toBeNull();
    expect(activeMock.db.contacts).toHaveLength(0);
    expect(pgp.isUnlocked()).toBe(false);
    expect(ui3.getStore().unlocked).toBe(false);
  }, 60000);

  it("P1-08 & P1-04: 半途文件重新导入完整离线包可续传完成；伪装工作区外发消息使用真实可验签 PGP 密文块", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "AlicePass#8", curve: "curve25519" });
    });
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "bob@example.com" });
    const bobKr = createKeyring();
    const bobBundle = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKr },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, bobPgp.privateKey, ""),
    );
    const aliceKr = await unprotectKeyring(activeMock.db.identity!.pqKeys!, "AlicePass#8");
    const aliceBundle = await buildSignedBundle(
      {
        pgpPublic: activeMock.db.identity!.publicKey,
        pgpFpr: activeMock.db.identity!.fingerprint,
        keyring: aliceKr,
      },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, activeMock.db.identity!.privateKey, "AlicePass#8"),
    );
    let bobCid = 0;
    await act(async () => {
      const c = await getStore().addContactFromKey(JSON.stringify(bobBundle), "Bob");
      bobCid = c.id;
    });

    // 构造 2 分片文件，先仅送达 manifest + chunk 0（1/2 未完成）
    const payload = new Uint8Array(FILE_CHUNK_SIZE + 5000);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 7 + 3) & 0xff;
    const fid = generateFileId();
    const fkey = generateFileKey();
    const fileSha = toHex(sha256(payload));
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fid,
      name: "resume-offline.bin",
      mime: "application/octet-stream",
      size: payload.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fkey),
    };
    const enc0 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: payload.subarray(0, FILE_CHUNK_SIZE) });
    const enc1 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: payload.subarray(FILE_CHUNK_SIZE) });
    const c0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 0, totalChunks: 2, nonceB64: enc0.nonceB64, ctB64: enc0.ctB64 };

    const sealBlocks = (obj: unknown) => {
      const mid = randomMsgId();
      const s = sealV2(
        JSON.stringify(obj),
        { fpr: bobPgp.fingerprint, keyring: bobKr },
        [{ fpr: activeMock.db.identity!.fingerprint, bundle: aliceBundle }],
        { bundle: bobBundle, ctx: { msgId: mid, recipients: [activeMock.db.identity!.fingerprint] } },
      );
      return splitMessage(sealToBytes(s), { msgId: mid }).map((b) => b.text);
    };

    const mBlocks = sealBlocks(manifest);
    const c0Blocks = sealBlocks(c0);

    // 仅导入第 0 片 -> 处于 receiving (1/2)
    await act(async () => {
      await getStore().receivePaste(mBlocks.join("\n\n"), bobCid);
      await getStore().receivePaste(c0Blocks.join("\n\n"), bobCid);
    });
    const sid = deriveLocalStorageId(bobPgp.fingerprint, fid, { conversationKey: `c:${bobCid}`, manifestSha256: fileSha });
    expect(getStore().fileTransfers[sid]?.status).toBe("receiving");
    expect(getStore().fileTransfers[sid]?.completedChunks).toBe(1);

    // 现在用户重新导入完整的 2/2 离线 .pigeon-file -> 必须续传完成（verified=true），而非误报“此前已完成”
    const fullOfflinePack =
      formatOfflineStreamHeader(mBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: enc0.nonceB64, ctB64: enc0.ctB64 }) +
      formatOfflineStreamChunk({ idx: 1, nonceB64: enc1.nonceB64, ctB64: enc1.ctB64 });

    await act(async () => {
      await getStore().importOfflineEncryptedFile(fullOfflinePack, bobCid);
    });
    expect(getStore().fileTransfers[sid]?.status).toBe("ready");
    expect(activeMock.db.attVerified.has(sid)).toBe(true);

    // P1-04: 触发备用抹除口令进入拟真日常模板，给模板联系人发送消息应产出真实签名 PGP 密文块
    await act(async () => {
      await getStore().setWipePassphrase("AlicePass#8", "WipeNow#99");
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock("WipeNow#99");
    });
    expect(getStore().unlocked).toBe(true);
    const decoyContact = getStore().contacts[0];
    expect(decoyContact).toBeDefined();
    await act(async () => {
      await getStore().sendMessage(decoyContact, "好的，下午三点开会见");
    });
    const decoyMsgs = getStore().messages[String(decoyContact.id)] ?? [];
    const sent = decoyMsgs[decoyMsgs.length - 1];
    expect(sent.direction).toBe("out");
    expect(sent.signatureOk).toBe(true);
    expect(sent.blocks.length).toBeGreaterThan(0);
    expect(sent.blocks[0]).toContain("BEGIN PIGEON MESSAGE");
  }, 60000);

  it("P1-06 & P1-17 & P1-19 & P1-20: 明文校验不因注入 fetch 放行；DM 收到 group 快照立即中止零联系人；pushBundleNow 严格验回执；128 人 HTTP 成员分页收齐", async () => {
    // 1. P1-06: 即使传入自定义 fetchImpl，非回环明文 http:// 必须默认被拒绝
    const dummyFetch: typeof fetch = async () => new Response("{}");
    await expect(probeRoomEndpoint("http://evil.example.com", dummyFetch)).rejects.toThrow(/https/i);

    // 2. P1-17: DM 端点收到 mode: "group" 快照必须立即 failFatal("mode_mismatch") 且绝不向本地写入任何联系人
    const alicePgp = await pgp.generateIdentity({ name: "Alice", email: "alice@example.com" });
    await pgp.unlockIdentity(alicePgp.privateKey, "");
    const fatalErrors: string[] = [];
    let stateCallbacks = 0;
    let fetchStep = 0;
    const spoofedModeFetch: typeof fetch = async (input) => {
      const u = String(input);
      if (u.endsWith("/health")) {
        return new Response(
          JSON.stringify({
            ok: true,
            kind: "pigeon-room",
            protocol: 2,
            mode: "dm",
            room_name: "DM",
            requires_secret: false,
            transport: ["http"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (u.endsWith("/api/challenge")) {
        return new Response(JSON.stringify({ nonce: "n1" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (u.endsWith("/api/join")) {
        fetchStep += 1;
        // 恶意服务端在 /api/join 篡改 mode 为 group 并注入陌生人
        return new Response(
          JSON.stringify({
            token: "tok-evil",
            room: {
              mode: "group",
              name: "FakeGroup",
              max_members: 128,
              members: [
                { fingerprint: alicePgp.fingerprint, public_key: alicePgp.publicKey, bundle: null },
                { fingerprint: "f".repeat(40), public_key: alicePgp.publicKey, bundle: null },
              ],
            },
            online: [alicePgp.fingerprint],
            messages: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const dmClient = new RoomClient({
      url: "https://dm-spoof.example.com",
      expectedMode: "dm",
      fetchImpl: spoofedModeFetch,
      identity: {
        getFingerprint: () => alicePgp.fingerprint,
        getPgpPublicKey: () => alicePgp.publicKey,
        getBundle: () => null,
        canSign: () => true,
      },
      getToken: () => null,
      setToken: () => {},
      handlers: {
        onRoomState: () => {
          stateCallbacks += 1;
        },
        onError: (code, _msg, fatal) => {
          if (fatal) fatalErrors.push(code);
        },
      },
    });
    dmClient.connect();
    await waitFor(() => expect(fatalErrors).toContain("mode_mismatch"));
    expect(fetchStep).toBe(1);
    expect(stateCallbacks).toBe(0);
    dmClient.disconnect();

    // 3. P1-19 + P1-20: 真实 RoomEngine (128 人 × 58KB) 通过 RoomClient HTTP 自动翻页收齐全部 128 名成员，
    //    且 pushBundleNow 在服务端不回传/错配 bundle_hash 时严禁返回 true
    const store = new MemoryRoomStore();
    const engine = new RoomEngine({
      config: parseRoomConfig({
        ROOM_MODE: "group",
        MAX_MEMBERS: "128",
        SYNC_MAX_BYTES: "1500000",
        ALLOW_PUBLIC_ROOM: "true",
      }),
      store,
      transports: ["http"],
    });
    const bigBundle = JSON.stringify({ v: 2, pad: "X".repeat(58_000) });
    const now = Date.now();
    for (let i = 0; i < 127; i++) {
      await store.memberJoinAtomic(
        {
          fingerprint: i.toString(16).padStart(40, "0"),
          publicKey: alicePgp.publicKey,
          bundle: bigBundle,
          joinedAt: now + i,
          updatedAt: now + i,
        },
        128,
      );
    }

    let dropBundleHashOnce = false;
    const engineFetch: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const authHeader = ((init?.headers as Record<string, string>)?.Authorization ?? "").replace(/^Bearer\s+/i, "");
      const okJson = (d: unknown) =>
        new Response(JSON.stringify(d), { status: 200, headers: { "Content-Type": "application/json" } });
      if (url.pathname === "/health") return okJson(engine.health({ roomScope: url.origin, storageReady: true }));
      if (url.pathname === "/api/challenge") return okJson(await engine.issueChallenge());
      if (url.pathname === "/api/join") return okJson(await engine.join(body, { peekQueue: true, expectedScope: url.origin }));
      if (url.pathname === "/api/sync") {
        const fpr = await engine.authenticateToken(authHeader);
        const res = await engine.sync(fpr, {
          bundle: body.bundle,
          omitMembers: body.omit_members === true,
          membersCursor: typeof body.members_cursor === "number" ? body.members_cursor : undefined,
        });
        if (dropBundleHashOnce) {
          dropBundleHashOnce = false;
          const { bundle_hash: _drop, ...withoutHash } = res;
          return okJson(withoutHash);
        }
        return okJson(res);
      }
      return new Response("{}", { status: 404 });
    };

    let token = "";
    let latestMemberCount = 0;
    const groupClient = new RoomClient({
      url: "https://biggroup.example.com",
      expectedMode: "group",
      fetchImpl: engineFetch,
      pollIntervalMs: 60_000,
      identity: {
        getFingerprint: () => alicePgp.fingerprint,
        getPgpPublicKey: () => alicePgp.publicKey,
        getBundle: () => bigBundle,
        canSign: () => true,
      },
      getToken: () => token || null,
      setToken: (t) => {
        token = t;
      },
      handlers: {
        onRoomState: (s) => {
          latestMemberCount = s.members.length;
        },
      },
    });
    groupClient.connect();
    await waitFor(() => expect(latestMemberCount).toBe(128), { timeout: 8000 });
    // P1-19: 服务端回传匹配 bundle_hash -> true；缺失 bundle_hash -> 抛错拒绝乐观成功
    expect(await groupClient.pushBundleNow()).toBe(true);
    dropBundleHashOnce = true;
    await expect(groupClient.pushBundleNow()).rejects.toThrow(/bundle_hash/);
    groupClient.disconnect();
  }, 60000);

  it("NEW-P1-04 & NEW-P2-01 & NEW-P2-02: IndexedDB onblocked/onversionchange 处理；mockTauriDb 与 webDb 契约一致；隐藏挂载即刻自动锁屏", async () => {
    // 1. NEW-P1-04: onblocked 抛出 DatabaseUpgradeBlockedError
    installContractMockIndexedDB({ triggerBlocked: true });
    await resetWebDbConnection();
    await expect(webDbInvoke("identity_gate_status")).rejects.toThrow(DatabaseUpgradeBlockedError);

    // 2. NEW-P1-04: onversionchange 触发自动关闭旧连接并通知订阅者
    const env = installContractMockIndexedDB({ initialVersion: 4 });
    await resetWebDbConnection();
    let versionChanges = 0;
    const unsub = onWebDbVersionChange(() => {
      versionChanges += 1;
    });
    await webDbInvoke("identity_gate_status");
    env.fireVersionChange();
    expect(versionChanges).toBe(1);
    expect(env.openDbs.some((d) => d.closed)).toBe(true);
    unsub();

    // 3. NEW-P2-01: 契约对拍 —— mockTauriDb 与 webDb 在关键安全命令上行为严格一致
    installContractMockIndexedDB({ initialVersion: 0 });
    await resetWebDbConnection();
    const contractMock = createMockTauriDb();
    const sampleId = {
      name: "Contract",
      email: "c@example.com",
      publicKey: "PUB",
      privateKey: "PRIV",
      fingerprint: "c".repeat(40),
      curve: "curve25519",
      hasPassphrase: true,
      pqKeys: "PQR1:test",
      createdAt: 123,
    };

    for (const invokeFn of [contractMock.invoke, webDbInvoke]) {
      const created = (await invokeFn("identity_create_if_empty", { identity: sampleId })) as { workspaceEpoch: string };
      expect(created.workspaceEpoch).toBeTruthy();

      // settings_batch_set_guarded 推进共享代次并写入合法权威阈值 FAILED_WIPE_LIMIT_KEY=3
      const batch = (await invokeFn("settings_batch_set_guarded", {
        entries: [{ key: FAILED_WIPE_LIMIT_KEY, value: "3" }],
        expectedEpoch: created.workspaceEpoch,
        advanceEpoch: true,
      })) as { workspaceEpoch: string };
      expect(batch.workspaceEpoch).not.toBe(created.workspaceEpoch);

      // 使用旧代次更新身份必须失败
      await expect(
        invokeFn("identity_update_guarded", { identity: sampleId, expectedEpoch: created.workspaceEpoch }),
      ).rejects.toThrow();

      // failed_unlock_increment 必须读取 DB 权威阈值（FAILED_WIPE_LIMIT_KEY=3），不依赖客户端传参
      const inc1 = (await invokeFn("failed_unlock_increment", { expectedEpoch: batch.workspaceEpoch })) as {
        count: number;
        reachedLimit: boolean;
      };
      expect(inc1).toMatchObject({ count: 1, reachedLimit: false });
      const inc2 = (await invokeFn("failed_unlock_increment", { expectedEpoch: batch.workspaceEpoch })) as {
        count: number;
        reachedLimit: boolean;
      };
      expect(inc2).toMatchObject({ count: 2, reachedLimit: false });
      const inc3 = (await invokeFn("failed_unlock_increment", { expectedEpoch: batch.workspaceEpoch })) as {
        count: number;
        reachedLimit: boolean;
      };
      expect(inc3).toMatchObject({ count: 3, reachedLimit: true });
    }

    // 4. NEW-P2-02: 文档挂载即处于 hidden 状态且启用 lockOnBlur，立即触发自动锁定
    activeMock.reset();
    pgp.lockIdentity();
    const origVis = Object.getOwnPropertyDescriptor(document, "visibilityState");
    try {
      const { getStore } = await mountStore();
      await act(async () => {
        await getStore().createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "HidePass#1", curve: "curve25519" });
        await getStore().setSetting("lockOnBlur", true);
      });
      expect(getStore().unlocked).toBe(true);
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
      await act(async () => {
        await getStore().setSetting("autoLockMins", 5);
      });
      await waitFor(() => expect(getStore().unlocked).toBe(false));
      expect(pgp.isUnlocked()).toBe(false);
    } finally {
      if (origVis) Object.defineProperty(document, "visibilityState", origVis);
      else Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    }
  }, 60000);
});
