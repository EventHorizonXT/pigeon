// @vitest-environment jsdom
// GPT-6.3 Astra 三轮复审专项回归测试：
// 直接复现并验证二轮报告中的 2 项 NEW2-P0、3 项 NEW2-P1、1 项 P1-20 及全部剩余 PARTIAL 缺口
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, act, waitFor, cleanup, fireEvent, screen } from "@testing-library/react";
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

vi.mock("@tauri-apps/plugin-dialog", () => ({
  save: vi.fn().mockResolvedValue(null),
  open: vi.fn().mockResolvedValue(null),
}));

import * as pgp from "../lib/pgp";
import { sha256 } from "../lib/pq";
import {
  b64,
  buildBundle,
  buildSignedBundle,
  createKeyring,
  toHex,
  unb64,
  validatePqKeyringStructure,
} from "../lib/bundle";
import { openSealV2, sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { splitMessage, randomMsgId, parseBlocks, assemble } from "../lib/envelope";
import {
  deriveLocalDek,
  encryptLocalAttachmentChunk,
  streamDecryptLocalAttachment,
  LocalAttachmentIntegrityError,
} from "../lib/localCrypto";
import {
  FILE_CHUNK_SIZE,
  deriveLocalStorageId,
  encodeAttachmentMessage,
  encryptFileChunk,
  generateFileId,
  generateFileKey,
  parseAttachmentMessage,
  type FileChunkPayload,
  type FileManifestPayload,
} from "../lib/fileTransfer";
import {
  FAILED_UNLOCK_COUNT_KEY,
  WIPE_VERIFIER_KEY,
  createWipeVerifier,
} from "../lib/wipeProtection";
import { inspectRasterDimensions } from "../lib/platform";
import { RoomClient } from "../lib/roomClient";
import { StoreProvider, useStore } from "../lib/store";
import Onboarding from "../components/Onboarding";

function renderStore(props?: { roomFetch?: typeof fetch }) {
  let ctx!: ReturnType<typeof useStore>;
  function Probe() {
    ctx = useStore();
    return null;
  }
  const utils = render(
    <StoreProvider roomFetch={props?.roomFetch}>
      <Probe />
    </StoreProvider>,
  );
  return { ...utils, getStore: () => ctx };
}

/** 精确翻转 OpenPGP 主私钥加密载荷中的字节，确保 readPrivateKey 成功解析且 decryptKey 报 Incorrect key passphrase */
async function bitFlipArmoredPrivateKey(armored: string, validPassphrase: string): Promise<string> {
  const lines = armored.split(/\r?\n/);
  const bodyStart = lines.findIndex((l) => l.trim() === "") + 1;
  const bodyEnd = lines.findIndex((l, idx) => idx > bodyStart && (l.startsWith("=") || l.startsWith("-----END")));
  const b64Body = lines.slice(bodyStart, bodyEnd).join("");
  const origBytes = unb64(b64Body);

  const rebuild = (bytes: Uint8Array): string => {
    const nextB64 = b64(bytes);
    let crc = 0xb704ce;
    for (let i = 0; i < bytes.length; i++) {
      crc ^= bytes[i] << 16;
      for (let j = 0; j < 8; j++) {
        crc <<= 1;
        if (crc & 0x1000000) crc ^= 0x1864cfb;
      }
    }
    const crcBytes = new Uint8Array([(crc >> 16) & 0xff, (crc >> 8) & 0xff, crc & 0xff]);
    const wrapped: string[] = [];
    for (let i = 0; i < nextB64.length; i += 64) wrapped.push(nextB64.slice(i, i + 64));
    return [
      ...lines.slice(0, bodyStart),
      ...wrapped,
      `=${b64(crcBytes)}`,
      ...lines.slice(bodyEnd + (lines[bodyEnd]?.startsWith("=") ? 1 : 0)),
    ].join("\n");
  };

  for (let pos = 40; pos < Math.min(origBytes.length - 16, 260); pos += 4) {
    const candidate = new Uint8Array(origBytes);
    candidate[pos] ^= 0xff;
    const candidateArmor = rebuild(candidate);
    try {
      await pgp.decryptPrivateKeyLocal(candidateArmor, validPassphrase);
    } catch (err) {
      if (pgp.isPassphraseMismatchError(err)) {
        return candidateArmor;
      }
    }
  }
  throw new Error("未能构造触发 OpenPGP Incorrect key passphrase 的位翻转私钥样本");
}

describe("Pigeon Round-3 专项回归：全部 NEW2-P0 / NEW2-P1 / 剩余 PARTIAL 缺口", () => {
  beforeEach(() => {
    activeMock = createMockTauriDb();
    invokeInterceptor = null;
    pgp.lockIdentity();
    localStorage.clear();
  });

  afterEach(() => {
    invokeInterceptor = null;
    cleanup();
    pgp.lockIdentity();
    localStorage.clear();
  });

  it("P0-01 & P0-03: 受损/位翻转 PGP 私钥连续输入 3 次正确口令绝不计数、绝不触发抹除；碰撞验证器遇受损主钥同样中止抹除", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));

    await act(async () => {
      await ui.getStore().createIdentity({
        name: "CorruptGuard",
        email: "cg@test",
        passphrase: "RightPassword#1",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    const origFpr = ui.getStore().identity!.fingerprint;
    act(() => ui.getStore().lock());

    // 破坏本地 PGP 私钥内部加密体（保持 Armor & CRC24 有效，OpenPGP.js 报 Incorrect key passphrase）
    const corruptedArmor = await bitFlipArmoredPrivateKey(activeMock.db.identity!.privateKey, "RightPassword#1");
    activeMock.db.identity!.privateKey = corruptedArmor;

    let shredCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "secure_shred_all") shredCalls += 1;
      return next(cmd, args);
    };

    // 连续输入 3 次正确主口令：全部抛 KeyringCorruptedError，计数保持 0，原身份零损毁
    for (let i = 0; i < 3; i++) {
      await expect(ui.getStore().unlock("RightPassword#1")).rejects.toSatisfy((err: unknown) =>
        pgp.isKeyringCorruptedError(err),
      );
      expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("0");
      expect(shredCalls).toBe(0);
      expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    }

    // P0-03: 即使存在历史碰撞的备用抹除验证器，遇到受损主私钥时也不得误抹
    activeMock.db.settings.set(WIPE_VERIFIER_KEY, await createWipeVerifier("RightPassword#1"));
    await expect(ui.getStore().unlock("RightPassword#1")).rejects.toSatisfy((err: unknown) =>
      pgp.isKeyringCorruptedError(err),
    );
    expect(shredCalls).toBe(0);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
  }, 30000);

  it("NEW-P0-03 & P0-02: 全部身份路径在末次持久化注入本窗 lock 或跨窗清空后，严格保持锁定且不残留全局私钥", async () => {
    // 1. createIdentity 末次 settings_set 返回前触发 lock()
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    let lockedOnCreate = false;
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if ((cmd === "settings_set" || cmd === "settings_batch_set_guarded") && !lockedOnCreate) {
        lockedOnCreate = true;
        ui1.getStore().lock();
      }
      return res;
    };
    await expect(
      ui1.getStore().createIdentity({ name: "C1", email: "", passphrase: "CreatePass#1", curve: "curve25519" }),
    ).rejects.toThrow(/已锁定|已变更/);
    expect(ui1.getStore().unlocked).toBe(false);
    expect(ui1.getStore().identity).toBeNull();
    expect(pgp.isUnlocked()).toBe(false);
    ui1.unmount();

    // 2. importFullBackup 末次 restore_full_backup_atomic 返回前触发 lock()
    activeMock.reset();
    invokeInterceptor = null;
    const uiPrep = renderStore();
    await waitFor(() => expect(uiPrep.getStore().ready).toBe(true));
    let backupJson = "";
    await act(async () => {
      await uiPrep.getStore().createIdentity({ name: "BakSrc", email: "", passphrase: "BakSrcPass#1", curve: "curve25519" });
      backupJson = await uiPrep.getStore().exportFullBackup("BackupPass#9");
    });
    uiPrep.unmount();

    activeMock.reset();
    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "restore_full_backup_atomic") {
        ui2.getStore().lock();
      }
      return res;
    };
    await expect(ui2.getStore().importFullBackup(backupJson, "BackupPass#9")).rejects.toThrow(/已锁定|已变更/);
    expect(ui2.getStore().unlocked).toBe(false);
    expect(ui2.getStore().identity).toBeNull();
    expect(pgp.isUnlocked()).toBe(false);
    ui2.unmount();

    // 3. importIdentityFlow 末次 identity_create_if_empty 返回前触发 lock()
    const rawKey = await pgp.generateIdentity({ name: "ImpUser", email: "", passphrase: "ImpPass#1" });
    activeMock.reset();
    invokeInterceptor = null;
    const ui3 = renderStore();
    await waitFor(() => expect(ui3.getStore().ready).toBe(true));
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "identity_create_if_empty") {
        ui3.getStore().lock();
      }
      return res;
    };
    await expect(ui3.getStore().importIdentityFlow(rawKey.privateKey, "ImpPass#1")).rejects.toThrow(/已锁定|已变更/);
    expect(ui3.getStore().unlocked).toBe(false);
    expect(ui3.getStore().identity).toBeNull();
    expect(pgp.isUnlocked()).toBe(false);
    ui3.unmount();

    // 4. rotateKeys & changePass 写后跨窗清空（未收到通知前）必须丢弃旧解锁态
    activeMock.reset();
    invokeInterceptor = null;
    const ui4 = renderStore();
    await waitFor(() => expect(ui4.getStore().ready).toBe(true));
    await act(async () => {
      await ui4.getStore().createIdentity({ name: "CrossWin", email: "", passphrase: "CrossPass#1", curve: "curve25519" });
    });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "identity_update_guarded") {
        // 模拟另一窗口随即完成抹除
        activeMock.reset();
      }
      return res;
    };
    await act(async () => {
      await expect(ui4.getStore().rotateKeys()).rejects.toThrow(/已.*清理|中止/);
    });
    expect(ui4.getStore().unlocked).toBe(false);
    expect(ui4.getStore().identity).toBeNull();
    expect(pgp.isUnlocked()).toBe(false);
    ui4.unmount();

    activeMock.reset();
    invokeInterceptor = null;
    const ui5 = renderStore();
    await waitFor(() => expect(ui5.getStore().ready).toBe(true));
    await act(async () => {
      await ui5.getStore().createIdentity({ name: "CrossPass", email: "", passphrase: "CrossPass#2", curve: "curve25519" });
    });
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "identity_update_guarded") {
        activeMock.reset();
      }
      return res;
    };
    await act(async () => {
      await expect(ui5.getStore().changePass("CrossPass#2", "CrossPass#3")).rejects.toThrow();
    });
    expect(ui5.getStore().unlocked).toBe(false);
    expect(ui5.getStore().identity).toBeNull();
    expect(pgp.isUnlocked()).toBe(false);
  }, 30000);

  it("NEW2-P0-01 & P1-07: 并发到达的 2 片清单前分片各自独立持久化零覆盖，锁后重开补清单 2/2 验证完成；删联系人同步清空 OOO 行", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));

    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "", passphrase: "AlicePass#1", curve: "curve25519" });
    });
    const aliceFpr = ui.getStore().identity!.fingerprint;
    const alicePub = ui.getStore().identity!.publicKey;

    const bob = await pgp.generateIdentity({ name: "Bob", email: "" });
    const bobPriv = await pgp.decryptPrivateKeyLocal(bob.privateKey, "");
    let bobCid = 0;
    await act(async () => {
      const c = await ui.getStore().addContactFromKey(bob.publicKey, "Bob");
      bobCid = c.id;
    });

    const data = new Uint8Array(FILE_CHUNK_SIZE + 500);
    for (let i = 0; i < data.length; i++) data[i] = (i * 29 + 7) & 0xff;
    const fileSha = toHex(sha256(data));
    const fileId = generateFileId();
    const fileKey = generateFileKey();

    const makeBlock = async (payload: object) => {
      const mid = randomMsgId();
      const ct = await pgp.encryptAndSignWithKey(
        pgp.encodePgpContext({ text: JSON.stringify(payload), from: bob.fingerprint, msgId: mid, recipients: [aliceFpr] }),
        alicePub,
        bobPriv,
      );
      return splitMessage(ct, { msgId: mid }).map((b) => b.text).join("\n\n");
    };

    const chunk0Enc = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(0, FILE_CHUNK_SIZE) });
    const chunk1Enc = encryptFileChunk({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(FILE_CHUNK_SIZE) });
    const block0 = await makeBlock({ kind: "pigeon-file-chunk", v: 1, fileId, idx: 0, totalChunks: 2, ...chunk0Enc } satisfies FileChunkPayload);
    const block1 = await makeBlock({ kind: "pigeon-file-chunk", v: 1, fileId, idx: 1, totalChunks: 2, ...chunk1Enc } satisfies FileChunkPayload);
    const manifestBlock = await makeBlock({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "concurrent.bin",
      mime: "application/octet-stream",
      size: data.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fileKey),
    } satisfies FileManifestPayload);

    // 汇合点屏障：强制两个并发 file_transfer_upsert 同时进入后再一起释放
    let arrived = 0;
    let releaseBarrier!: () => void;
    const barrier = new Promise<void>((r) => {
      releaseBarrier = r;
    });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        arrived += 1;
        if (arrived === 2) releaseBarrier();
        await barrier;
      }
      return next(cmd, args);
    };

    const [r0, r1] = await Promise.all([
      ui.getStore().receivePaste(block0, bobCid),
      ui.getStore().receivePaste(block1, bobCid),
    ]);
    invokeInterceptor = null;
    expect(r0.addedCount).toBe(1);
    expect(r1.addedCount).toBe(1);
    // 持久化必须存在两条独立的 ooo_*:0 和 ooo_*:1 记录，绝不互相覆盖！
    expect(activeMock.db.fileTransfers.size).toBe(2);

    // 锁定并重新解锁后投递清单：2/2 完整还原并通过 SHA-256 验证
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("AlicePass#1");
    });
    await act(async () => {
      await ui.getStore().receivePaste(manifestBlock, bobCid);
    });
    const expectedSid = deriveLocalStorageId(bob.fingerprint, fileId, {
      conversationKey: `c:${bobCid}`,
      manifestSha256: fileSha,
    });
    expect(ui.getStore().fileTransfers[expectedSid]?.status).toBe("ready");
    expect(activeMock.db.attVerified.has(expectedSid)).toBe(true);
    expect(activeMock.db.fileTransfers.size).toBe(0);

    // P1-07: 再投递一个未到清单的 OOO 分片后删除联系人，所有 ooo_* 持久化记录必须一并清空
    const orphanFileId = generateFileId();
    const orphanEnc = encryptFileChunk({
      fileKey: generateFileKey(),
      fileId: orphanFileId,
      idx: 0,
      totalChunks: 1,
      fileSha256: "a".repeat(64),
      plaintext: new Uint8Array([1, 2, 3]),
    });
    const orphanBlock = await makeBlock({
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: orphanFileId,
      idx: 0,
      totalChunks: 1,
      ...orphanEnc,
    } satisfies FileChunkPayload);
    await act(async () => {
      await ui.getStore().receivePaste(orphanBlock, bobCid);
    });
    expect(activeMock.db.fileTransfers.size).toBe(1);
    await act(async () => {
      await ui.getStore().deleteContact(bobCid);
    });
    expect(activeMock.db.fileTransfers.size).toBe(0);
  }, 30000);

  it("NEW-P0-01 & NEW2-P1-03: 共用同一旧明文槽位的两条消息全部切换至 PGA2，0 字节旧件写认证终帧，流式迁移首片即落盘", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "MigOwner", email: "", passphrase: "MigPass#1", curve: "curve25519" });
    });
    const bob = await pgp.generateIdentity({ name: "Bob", email: "" });
    let bobCid = 0;
    await act(async () => {
      bobCid = (await ui.getStore().addContactFromKey(bob.publicKey, "Bob")).id;
    });
    act(() => ui.getStore().lock());

    // 1. 构造共用旧明文槽位的 2 条消息（3 个 192 KiB 分片）
    const sharedSid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const bigBytes = new Uint8Array(FILE_CHUNK_SIZE * 2 + 123);
    for (let i = 0; i < bigBytes.length; i++) bigBytes[i] = (i * 11) & 0xff;
    const bigSha = toHex(sha256(bigBytes));
    activeMock.db.attFiles.set(sharedSid, bigBytes);
    activeMock.db.attMeta.set(sharedSid, { format: "plain", plainSize: bigBytes.byteLength, sha256: bigSha });
    activeMock.db.attVerified.add(sharedSid);

    const descShared = encodeAttachmentMessage({
      fileId: sharedSid,
      storageId: sharedSid,
      name: "shared.bin",
      mime: "application/octet-stream",
      size: bigBytes.byteLength,
      sha256: bigSha,
      totalChunks: 3,
    });
    await activeMock.invoke("message_add", {
      message: { contactId: bobCid, groupId: null, direction: "in", body: descShared, msgId: "SHARED_1", blocks: [], signatureOk: true, status: "local", senderFpr: bob.fingerprint, createdAt: Date.now() },
    });
    await activeMock.invoke("message_add", {
      message: { contactId: bobCid, groupId: null, direction: "in", body: descShared, msgId: "SHARED_2", blocks: [], signatureOk: true, status: "local", senderFpr: bob.fingerprint, createdAt: Date.now() + 1 },
    });

    // 2. 构造 0 字节原生旧明文附件
    const emptySid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const emptySha = toHex(sha256(new Uint8Array(0)));
    activeMock.db.attFiles.set(emptySid, new Uint8Array(0));
    activeMock.db.attMeta.set(emptySid, { format: "plain", plainSize: 0, sha256: emptySha });
    activeMock.db.attVerified.add(emptySid);
    const descEmpty = encodeAttachmentMessage({
      fileId: emptySid,
      storageId: emptySid,
      name: "empty.txt",
      mime: "text/plain",
      size: 0,
      sha256: emptySha,
      totalChunks: 1,
    });
    await activeMock.invoke("message_add", {
      message: { contactId: bobCid, groupId: null, direction: "in", body: descEmpty, msgId: "EMPTY_1", blocks: [], signatureOk: true, status: "local", senderFpr: bob.fingerprint, createdAt: Date.now() + 2 },
    });

    // 记录首次 attachment_put_chunk 之前从 sharedSid 读取的累计字节数（验证单遍流式 O(1) 内存，NEW2-P1-03）
    let readBytesBeforeFirstPut = 0;
    let sawFirstPutForShared = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_read_chunk" && args?.fileId === sharedSid && !sawFirstPutForShared) {
        readBytesBeforeFirstPut += Number(args?.length ?? 0);
      }
      if (cmd === "attachment_put_chunk" && args?.fileId !== emptySid && Number(args?.index) === 0 && readBytesBeforeFirstPut > 0) {
        sawFirstPutForShared = true;
      }
      return next(cmd, args);
    };

    await act(async () => {
      await ui.getStore().unlock("MigPass#1");
    });
    invokeInterceptor = null;

    // 首次写片前仅读取 1 个 192 KiB 分片，而非整件 384+ KiB
    expect(sawFirstPutForShared).toBe(true);
    expect(readBytesBeforeFirstPut).toBeLessThanOrEqual(FILE_CHUNK_SIZE);

    // 两条共用旧槽位的消息必须全部指向新 PGA2 槽，且旧槽已删除
    const msgs = ui.getStore().messages[String(bobCid)] ?? [];
    const m1 = msgs.find((m) => m.msgId === "SHARED_1")!;
    const m2 = msgs.find((m) => m.msgId === "SHARED_2")!;
    const a1 = parseAttachmentMessage(m1.body)!;
    const a2 = parseAttachmentMessage(m2.body)!;
    expect(a1.storageId).not.toBe(sharedSid);
    expect(a1.storageId).toBe(a2.storageId);
    expect(activeMock.db.attFiles.has(sharedSid)).toBe(false);
    expect(activeMock.db.attMeta.get(a1.storageId!)?.format).toBe("pga2");

    // 0 字节旧件必须迁移为 57 字节认证 PGA2 终帧，且旧槽已删除
    const mEmpty = msgs.find((m) => m.msgId === "EMPTY_1")!;
    const aEmpty = parseAttachmentMessage(mEmpty.body)!;
    expect(aEmpty.storageId).not.toBe(emptySid);
    expect(activeMock.db.attFiles.has(emptySid)).toBe(false);
    expect(activeMock.db.attMeta.get(aEmpty.storageId!)?.format).toBe("pga2");
    expect(activeMock.db.attFiles.get(aEmpty.storageId!)?.byteLength).toBe(57);
  }, 30000);

  it("NEW-P0-02 & P0-10: 日志写入期间 lock 不复活 receiving；复读瞬时 I/O 错保留文件与日志，重开后幂等组装完成", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "RecOwner", email: "", passphrase: "RecPass#1", curve: "curve25519" });
    });
    const aliceFpr = ui.getStore().identity!.fingerprint;
    const alicePub = ui.getStore().identity!.publicKey;
    const bob = await pgp.generateIdentity({ name: "Bob", email: "" });
    const bobPriv = await pgp.decryptPrivateKeyLocal(bob.privateKey, "");
    let bobCid = 0;
    await act(async () => {
      bobCid = (await ui.getStore().addContactFromKey(bob.publicKey, "Bob")).id;
    });

    const data = new TextEncoder().encode("transient-io-and-lock-guard-payload");
    const fileSha = toHex(sha256(data));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const encChunk = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: fileSha, plaintext: data });

    const makeBlock = async (payload: object) => {
      const mid = randomMsgId();
      const ct = await pgp.encryptAndSignWithKey(
        pgp.encodePgpContext({ text: JSON.stringify(payload), from: bob.fingerprint, msgId: mid, recipients: [aliceFpr] }),
        alicePub,
        bobPriv,
      );
      return splitMessage(ct, { msgId: mid }).map((b) => b.text).join("\n\n");
    };
    const manifestBlock = await makeBlock({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "report.txt",
      mime: "text/plain",
      size: data.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: fileSha,
      fileKeyB64: b64(fileKey),
    } satisfies FileManifestPayload);
    const chunkBlock = await makeBlock({
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 1,
      ...encChunk,
    } satisfies FileChunkPayload);

    // 1. NEW-P0-02: 在 file_transfer_upsert 返回前注入 lock()，UI 不得复活 receiving，且 addedCount = 0
    let lockedOnce = false;
    invokeInterceptor = async (cmd, args, next) => {
      const res = await next(cmd, args);
      if (cmd === "file_transfer_upsert" && !lockedOnce) {
        lockedOnce = true;
        ui.getStore().lock();
      }
      return res;
    };
    let lockedRep!: Awaited<ReturnType<ReturnType<typeof ui.getStore>["receivePaste"]>>;
    await act(async () => {
      lockedRep = await ui.getStore().receivePaste(manifestBlock, bobCid);
    });
    invokeInterceptor = null;
    expect(lockedRep.addedCount).toBe(0);
    expect(lockedRep.errors.length).toBeGreaterThan(0);
    expect(ui.getStore().unlocked).toBe(false);
    expect(Object.keys(ui.getStore().fileTransfers)).toHaveLength(0);

    // 重新解锁并正常接收清单（Step 1 在 messageAddIfAbsent 前锁定仅留下 msgId=0 槽，重投清单补建真实父消息后再续传分片）
    await act(async () => {
      await ui.getStore().unlock("RecPass#1");
    });
    const manRep = await act(async () => ui.getStore().receivePaste(manifestBlock, bobCid));
    expect(manRep.errors).toHaveLength(0);
    const sid = deriveLocalStorageId(bob.fingerprint, fileId, { conversationKey: `c:${bobCid}`, manifestSha256: fileSha });

    // 2. P0-10: 在末片组装后的首次复读注入瞬时 I/O 错误 -> 绝不删除已组装文件或日志；再次解锁自动幂等恢复到 ready！
    let failFirstRead = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_read_chunk" && args?.fileId === sid && failFirstRead) {
        failFirstRead = false;
        throw new Error("EIO: transient disk busy");
      }
      return next(cmd, args);
    };
    const ioRep = await ui.getStore().receivePaste(chunkBlock, bobCid);
    invokeInterceptor = null;
    expect(ioRep.errors.length).toBeGreaterThan(0);
    // 已组装文件与传输日志均被完整保留（绝未误删）
    expect(activeMock.db.attFiles.has(sid)).toBe(true);
    expect(activeMock.db.fileTransfers.has(sid)).toBe(true);

    // 锁后重开 -> prepareUnlockedWorkspace 自动重入 finalizeIncomingTransfer -> 幂等组装并验证成功！
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("RecPass#1");
    });
    await waitFor(() => {
      expect(ui.getStore().fileTransfers[sid]?.status).toBe("ready");
    });
    expect(activeMock.db.attVerified.has(sid)).toBe(true);
    expect(activeMock.db.fileTransfers.has(sid)).toBe(false);
  }, 30000);

  it("NEW2-P1-01 & NEW2-P1-02: 取消离线附件重试保留原消息与副本；抹除后入站模板具备真实可验签密文块", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));

    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Owner",
        email: "",
        passphrase: "MainPass#1",
        curve: "curve25519",
        wipePassphrase: "ErasePass#9",
      });
    });
    const bob = await pgp.generateIdentity({ name: "Bob", email: "" });
    let bobContact!: (typeof ui extends { getStore: () => { contacts: infer C } } ? C : never)[number];
    await act(async () => {
      bobContact = await ui.getStore().addContactFromKey(bob.publicKey, "Bob");
    });

    // 先生成一条可验证附件消息并置为 partial
    await act(async () => {
      await ui.getStore().sendFile(
        { contact: bobContact },
        { name: "plan.txt", type: "text/plain", data: new TextEncoder().encode("retry-body") },
        { autoDownloadOffline: false },
      );
    });
    const msgsBefore = ui.getStore().messages[String(bobContact.id)] ?? [];
    expect(msgsBefore).toHaveLength(1);
    const partialMsg = { ...msgsBefore[0], status: "partial" as const };

    // 模拟 Tauri 原生保存对话框被用户取消（dialog.save 返回 null）
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    try {
      await act(async () => {
        await ui.getStore().retryMessage(partialMsg);
      });
    } finally {
      if (origTauri === undefined) delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
      else (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = origTauri;
    }
    // 原消息与已验证附件副本均完整保留！
    expect(ui.getStore().messages[String(bobContact.id)]).toHaveLength(1);
    expect(activeMock.db.attVerified.size).toBe(1);

    // NEW2-P1-02: 触发抹除后检查全部入站与出站模板消息均带有真实密文块且入站块可实际验签
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("ErasePass#9");
    });
    const allDecoyMsgs = Object.values(ui.getStore().messages).flat();
    const inboundDecoys = allDecoyMsgs.filter((m) => m.direction === "in");
    expect(inboundDecoys.length).toBeGreaterThan(0);
    for (const m of inboundDecoys) {
      expect(m.signatureOk).toBe(true);
      expect(m.blocks.length).toBeGreaterThan(0);
      const contact = ui.getStore().contacts.find((c) => c.id === m.contactId)!;
      const parsed = parseBlocks(m.blocks.join("\n\n")).blocks;
      const asm = assemble(parsed);
      expect(asm.complete && asm.binary).toBeTruthy();
      const dec = await pgp.decryptFrom(asm.binary!, contact.publicKey);
      expect(dec.signatureOk).toBe(true);
    }
  }, 30000);

  it("P0-07 & P0-08 & NEW-P1-05 & P1-16 & P1-17 & P1-21 & P1-28 & P2-03 & P2-05 & NEW-P2-01 全面契约与边界验证", async () => {
    // 1. P0-07: 冷启动存在 pending_wipe_retry 时必须进入恢复错误态
    localStorage.setItem("pigeon_pending_wipe_retry", "上次数据销毁未完成");
    const uiErr = renderStore();
    await waitFor(() => expect(uiErr.getStore().ready).toBe(true));
    expect(uiErr.getStore().initState).toBe("error");
    expect(uiErr.getStore().initError).toContain("上次数据销毁未完成");
    uiErr.unmount();
    localStorage.clear();

    // 2. P0-08: setFailedWipeLimit 必须推进 workspaceEpoch，阻断并发旧代次抹除
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "EpochU", email: "", passphrase: "EpochPass#1", curve: "curve25519", failedWipeLimit: 3 });
    });
    const oldEpoch = activeMock.db.workspaceEpoch;
    await act(async () => {
      await ui.getStore().setFailedWipeLimit("EpochPass#1", 0);
    });
    expect(activeMock.db.workspaceEpoch).not.toBe(oldEpoch);
    await expect(activeMock.invoke("secure_shred_all", { expectedEpoch: oldEpoch })).rejects.toThrow(/变化|变更|epoch/i);

    // 3. P1-17: 重新加入同 URL 时若服务端模式由 dm 篡改为 group 必须拒绝覆盖
    let currentMode: "dm" | "group" = "dm";
    const modeFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return new Response(
          JSON.stringify({
            ok: true,
            kind: "pigeon-room",
            protocol: 2,
            mode: currentMode,
            room_name: "ModePinRoom",
            requires_secret: false,
            transport: ["http"],
            storage_ready: true,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ error: { code: "not_found", message: "mock" } }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    };
    ui.unmount();
    const uiRoom = renderStore({ roomFetch: modeFetch });
    await waitFor(() => expect(uiRoom.getStore().ready).toBe(true));
    await act(async () => {
      await uiRoom.getStore().unlock("EpochPass#1");
    });
    await act(async () => {
      await uiRoom.getStore().joinRoomEndpoint({ url: "https://pin-mode.workers.dev" });
    });
    currentMode = "group";
    await expect(uiRoom.getStore().joinRoomEndpoint({ url: "https://pin-mode.workers.dev" })).rejects.toThrow(/模式.*冲突|拒绝覆盖/);
    expect(uiRoom.getStore().roomEndpoints[0]?.mode).toBe("dm");
    uiRoom.unmount();

    // 4. NEW-P1-05: 0 字节 PGA2 文件被删空帧后必须抛 LocalAttachmentIntegrityError
    const dek = deriveLocalDek(createKeyring());
    await expect(
      streamDecryptLocalAttachment(
        "deadbeefdeadbeef",
        dek,
        async () => ({ bytes: new Uint8Array(0), totalSize: 0, eof: true }),
        () => {},
        { requireEncrypted: true, format: "pga2", expectedPlainSize: 0, expectedSha256: toHex(sha256(new Uint8Array(0))), expectedTotalChunks: 1 },
      ),
    ).rejects.toBeInstanceOf(LocalAttachmentIntegrityError);

    // 5. P1-16: openSealV2 在 requireRecipients=true 时拒绝缺失 recipients 的密文
    const krA = createKeyring();
    const krB = createKeyring();
    const bobBundle = buildBundle({ pgpFpr: "b".repeat(40), pgpPublic: "", keyring: krB });
    const sealedNoRecip = sealV2("hello", { fpr: "a".repeat(40), keyring: krA }, [{ fpr: "b".repeat(40), bundle: bobBundle }], {
      ctx: { roomId: "r1", msgId: "m1" },
    });
    const openedStrict = openSealV2(
      sealedNoRecip,
      { fpr: "b".repeat(40), keyring: krB },
      { edPk: krA.edPk, mldsaPk: krA.mldsaPk },
      { expectedFrom: "a".repeat(40), expectedRoomId: "r1", expectedMsgId: "m1", requireRecipients: true },
    );
    expect(openedStrict.sigOk).toBe(true);
    expect(openedStrict.contextOk).toBe(false);

    // 6. P1-28: 互换 ML-KEM-768 或 ML-DSA-65 公钥均被 validatePqKeyringStructure 拒绝
    const krSwappedKem = { ...krA, kem: { ...krA.kem, pk: krB.kem.pk } };
    const krSwappedDsa = { ...krA, mldsaPk: krB.mldsaPk };
    expect(() => validatePqKeyringStructure(krSwappedKem)).toThrow(/ML-KEM-768/);
    expect(() => validatePqKeyringStructure(krSwappedDsa)).toThrow(/ML-DSA-65/);

    // 7. P2-03: 10,000 × 10,000 BMP 头精确识别尺寸（含标准 40B BITMAPINFOHEADER）
    const bmp = new Uint8Array(54);
    bmp[0] = 0x42;
    bmp[1] = 0x4d;
    const dv = new DataView(bmp.buffer);
    dv.setUint32(14, 40, true);
    dv.setInt32(18, 10_000, true);
    dv.setInt32(22, 10_000, true);
    expect(inspectRasterDimensions(bmp)).toEqual({ width: 10_000, height: 10_000 });

    // 8. P1-21: RoomClient WS ACK 迟到的旧 seq 回执绝不误计入新 ACK 请求
    vi.useFakeTimers();
    try {
      const sentFrames: Array<Record<string, unknown>> = [];
      let sockHandler: ((ev: { data: string }) => void) | null = null;
      const fakeSock = {
        readyState: 1,
        send: (raw: string) => sentFrames.push(JSON.parse(raw)),
        close: () => {},
        set onmessage(fn: ((ev: { data: string }) => void) | null) {
          sockHandler = fn;
        },
        get onmessage() {
          return sockHandler;
        },
      };
      const rc = new RoomClient({
        url: "https://ack-seq.workers.dev",
        preferredTransport: "ws",
        identity: {
          getFingerprint: () => "a".repeat(40),
          getPgpPublicKey: () => "",
          getBundle: () => null,
          canSign: () => true,
        },
        handlers: {},
        getToken: () => "tok",
        setToken: () => {},
      });
      // 直接注入已在线 WS 状态测试请求 A 超时、请求 B 等待时 A 的迟到 ack_ok
      (rc as unknown as { ws: unknown; status: string; transport: string }).ws = fakeSock;
      (rc as unknown as { status: string }).status = "online";
      (rc as unknown as { transport: string }).transport = "ws";

      const pA = rc.ack(["q1"]);
      expect(sentFrames[0]).toMatchObject({ type: "ack", queue_ids: ["q1"], ack_seq: 1 });
      await vi.advanceTimersByTimeAsync(1600);
      await pA;

      const pB = rc.ack(["q2"]);
      expect(sentFrames[1]).toMatchObject({ type: "ack", queue_ids: ["q2"], ack_seq: 2 });
      // 送达迟到的 A 回执（ack_seq=1）：必须被忽略，不提前完成 B 也不累加 wsPageAcked
      (rc as unknown as { handleWsFrame: (g: number, frame: Record<string, unknown>) => void }).handleWsFrame(0, {
        type: "ack_ok",
        acked: 1,
        remaining: 1,
        ack_seq: 1,
      });
      expect((rc as unknown as { wsPageAcked: number }).wsPageAcked).toBe(0);
      // 送达旧服务端未带 ack_seq 的迟到 A 回执：同样扣除 timedOutWsAckCount 并忽略！
      (rc as unknown as { handleWsFrame: (g: number, frame: Record<string, unknown>) => void }).handleWsFrame(0, {
        type: "ack_ok",
        acked: 1,
        remaining: 1,
      });
      expect((rc as unknown as { wsPageAcked: number }).wsPageAcked).toBe(0);
      // 送达 B 自身回执（ack_seq=2）才结算
      (rc as unknown as { handleWsFrame: (g: number, frame: Record<string, unknown>) => void }).handleWsFrame(0, {
        type: "ack_ok",
        acked: 1,
        remaining: 0,
        ack_seq: 2,
      });
      await pB;
      expect((rc as unknown as { wsPageAcked: number }).wsPageAcked).toBe(1);
    } finally {
      vi.useRealTimers();
    }

    // 9. P2-05: Onboarding 导入标签选择超过 5 MiB 文件必须持续可见 5 MiB 错误（不被父表单 onChange 清空）
    activeMock.reset();
    const uiOnb = render(
      <StoreProvider>
        <Onboarding />
      </StoreProvider>,
    );
    await waitFor(() => expect(screen.getByRole("button", { name: "导入已有身份" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "导入已有身份" }));
    const fileInput = uiOnb.container.querySelector('input[type="file"]') as HTMLInputElement;
    const hugeFile = new File([new Uint8Array(5 * 1024 * 1024 + 10)], "too-large.asc", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [hugeFile] } });
    await waitFor(() => {
      expect(uiOnb.container.textContent).toContain("5 MiB");
    });
    uiOnb.unmount();

    // 10. NEW-P2-01: mockTauriDb 完整契约对拍（restore_full_backup_atomic 读 settingsEntries，拒不同指纹覆盖）
    const contractMock = createMockTauriDb();
    const idSeed = {
      name: "Contract",
      email: "",
      publicKey: "pub",
      privateKey: "priv",
      fingerprint: "a".repeat(40),
      curve: "curve25519",
      hasPassphrase: true,
      createdAt: Date.now(),
    };
    const resAtomic = (await contractMock.invoke("restore_full_backup_atomic", {
      identity: idSeed,
      settingsEntries: [{ key: "myCerts", value: '["fixture"]' }],
    })) as { workspaceEpoch: string };
    expect(contractMock.db.settings.get("myCerts")).toBe('["fixture"]');
    await expect(
      contractMock.invoke("identity_update_guarded", {
        identity: { ...idSeed, fingerprint: "b".repeat(40) },
        expectedEpoch: resAtomic.workspaceEpoch,
      }),
    ).rejects.toThrow(/指纹/);
    await expect(
      contractMock.invoke("identity_update_guarded", {
        identity: idSeed,
        expectedEpoch: "stale-epoch",
      }),
    ).rejects.toThrow(/变化|变更|epoch/i);
  }, 30000);
});
