// @vitest-environment jsdom
// GPT-6.3 Astra 四轮复审专项回归测试：
// 覆盖三轮报告全部 5 项 NEW3 回归 + P0-08 / P0-10 / P1-07 / P1-08 / P1-12 / P1-13 / P1-21 / P1-28 / P1-29 / P0-01 / P0-02 / NEW-P2-01
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, act, waitFor, cleanup, screen } from "@testing-library/react";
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
import { aeadEncrypt, randomSeed, sha256 } from "../lib/pq";
import { b64, toHex } from "../lib/bundle";
import { splitMessage, randomMsgId } from "../lib/envelope";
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
  FAILED_WIPE_LIMIT_KEY,
  PRIMARY_PASSPHRASE_VERIFIER_KEY,
  WIPE_VERIFIER_KEY,
  createWipeVerifier,
} from "../lib/wipeProtection";
import { RoomClient } from "../lib/roomClient";
import { StoreProvider, useStore } from "../lib/store";
import MessageBubble from "../components/MessageBubble";
import type { Message, RoomEndpoint } from "../lib/types";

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

async function makePeer(name: string) {
  const gen = await pgp.generateIdentity({ name, email: `${name}@example.com`, passphrase: "", curve: "curve25519" });
  const priv = await pgp.decryptPrivateKeyLocal(gen.privateKey, "");
  return {
    name,
    fpr: gen.fingerprint.toLowerCase(),
    pub: gen.publicKey,
    priv,
  };
}

async function sealControlForReceiver(
  sender: Awaited<ReturnType<typeof makePeer>>,
  receiverFpr: string,
  receiverPubKey: string,
  payload: FileManifestPayload | FileChunkPayload,
) {
  const msgId = randomMsgId();
  const body = pgp.encodePgpContext({
    text: JSON.stringify(payload),
    from: sender.fpr,
    msgId,
    recipients: [receiverFpr.toLowerCase()],
    ts: Date.now(),
  });
  const ct = await pgp.encryptAndSignWithKey(body, receiverPubKey, sender.priv);
  const blocks = splitMessage(ct, { chunkSize: 6000, msgId }).map((b) => b.text);
  return { msgId, text: blocks.join("\n\n"), blocks };
}

describe("Pigeon Round-4 专项对抗回归：5 项 NEW3 + 全部剩余阻断/细节缺口", () => {
  beforeEach(() => {
    activeMock = createMockTauriDb();
    invokeInterceptor = null;
    localStorage.clear();
    sessionStorage.clear();
    pgp.lockIdentity();
  });

  afterEach(() => {
    invokeInterceptor = null;
    cleanup();
    pgp.lockIdentity();
    localStorage.clear();
    sessionStorage.clear();
  });

  it("NEW3-P0-02: 绑定旧代次/指纹的 pending_wipe_retry 在切换新身份后绝不误删新身份；重试失败不回退无保护 wipeAll", async () => {
    // 1. 创建旧身份 A 并开启 1 次输错自动抹除
    const uiA = renderStore();
    await waitFor(() => expect(uiA.getStore().ready).toBe(true));
    await act(async () => {
      await uiA.getStore().createIdentity({
        name: "OldIdentityA",
        email: "",
        passphrase: "PassA#1234",
        curve: "curve25519",
        wipePassphrase: "WipeA#9999",
      });
    });
    const oldEpoch = activeMock.db.workspaceEpoch;
    const oldFpr = activeMock.db.identity!.fingerprint.toLowerCase();
    act(() => {
      uiA.getStore().lock();
    });

    // 注入 secure_shred_all 磁盘失败，验证绝不回退调用 wipe_all 且持久化绑定旧代次与指纹的 JSON 标记
    let wipeAllCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "secure_shred_all") {
        throw new Error("模拟磁盘权限不足无法粉碎附件");
      }
      if (cmd === "wipe_all") {
        wipeAllCalls += 1;
      }
      return next(cmd, args);
    };
    await act(async () => {
      await expect(uiA.getStore().unlock("WipeA#9999")).rejects.toThrow(/数据清理未完全通过校验/);
    });
    expect(wipeAllCalls).toBe(0);
    const rawPending = localStorage.getItem("pigeon_pending_wipe_retry");
    expect(rawPending).toBeTruthy();
    const parsedPending = JSON.parse(rawPending!) as { targetEpoch?: string; targetFingerprint?: string };
    expect(parsedPending.targetEpoch).toBe(oldEpoch);
    expect(parsedPending.targetFingerprint).toBe(oldFpr);
    uiA.unmount();

    // 2. 模拟用户在另一实例/修复后清库并新建身份 B（新 epoch + 新指纹），而 localStorage 仍留存旧清理标记
    invokeInterceptor = null;
    activeMock.reset();
    const genB = await pgp.generateIdentity({ name: "FreshIdentityB", email: "", passphrase: "PassB#5678", curve: "curve25519" });
    await activeMock.invoke("identity_create_if_empty", {
      identity: {
        name: "FreshIdentityB",
        email: "",
        publicKey: genB.publicKey,
        privateKey: genB.privateKey,
        fingerprint: genB.fingerprint.toLowerCase(),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: null,
        createdAt: Date.now(),
      },
    });
    const newFpr = activeMock.db.identity!.fingerprint.toLowerCase();
    const newEpoch = activeMock.db.workspaceEpoch;
    expect(newEpoch).not.toBe(oldEpoch);
    expect(newFpr).not.toBe(oldFpr);

    // 3. 冷启动加载：发现当前工作区已为新代次身份 B -> 自动清除过期标记并进入门禁，身份 B 毫发无损！
    let shredCalledOnNew = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "secure_shred_all" || cmd === "wipe_all") shredCalledOnNew += 1;
      return next(cmd, args);
    };
    const uiB = renderStore();
    await waitFor(() => expect(uiB.getStore().ready).toBe(true));
    expect(uiB.getStore().initState).toBe("ready");
    expect(shredCalledOnNew).toBe(0);
    expect(activeMock.db.identity?.fingerprint.toLowerCase()).toBe(newFpr);
    expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBeNull();

    // 4. 即使直接给 localStorage 写入仅绑定旧指纹的标记并手动触发 retryInit()，也绝不抹除新身份 B！
    localStorage.setItem(
      "pigeon_pending_wipe_retry",
      JSON.stringify({ message: "旧清理重试", targetFingerprint: oldFpr }),
    );
    await act(async () => {
      uiB.getStore().retryInit();
    });
    await waitFor(() => expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBeNull());
    expect(shredCalledOnNew).toBe(0);
    expect(activeMock.db.identity?.fingerprint.toLowerCase()).toBe(newFpr);
    uiB.unmount();
  }, 30000);

  it("NEW3-P0-03: 文件清单写完 message_add 后的第二次 persistIncomingTransfer 遇 lock，绝不复活 receiving 状态或计入 addedCount", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Receiver",
        email: "",
        passphrase: "RecvPass#1",
        curve: "curve25519",
      });
    });
    const peer = await makePeer("Sender");
    await act(async () => {
      await ui.getStore().addContactFromKey(peer.pub, peer.name);
    });
    const myId = ui.getStore().identity!;
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: generateFileId(),
      name: "secret.bin",
      mime: "application/octet-stream",
      size: 64,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: toHex(sha256(new Uint8Array(64))),
      fileKeyB64: b64(generateFileKey()),
    };
    const sealed = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, manifest);

    let upsertCount = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        upsertCount += 1;
        if (upsertCount === 2) {
          // 模拟 message_add 完成后、第二次同步 msgId 的 persistIncomingTransfer 期间触发锁屏
          ui.getStore().lock();
        }
      }
      return next(cmd, args);
    };

    let report!: Awaited<ReturnType<ReturnType<typeof useStore>["receivePaste"]>>;
    await act(async () => {
      report = await ui.getStore().receivePaste(sealed.text, null);
    });
    expect(upsertCount).toBe(2);
    expect(ui.getStore().unlocked).toBe(false);
    expect(report.addedCount).toBe(0);
    expect(report.errors.length).toBeGreaterThan(0);
    expect(Object.keys(ui.getStore().fileTransfers)).toHaveLength(0);
    ui.unmount();
  }, 30000);

  it("NEW3-P1-01: 附件重试发送成功后若删除旧消息失败，绝不删除旧附件槽位", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "", passphrase: "AlicePass#1", curve: "curve25519" });
    });
    const peer = await makePeer("Bob");
    const contact = await act(async () => ui.getStore().addContactFromKey(peer.pub, peer.name));

    // 先离线发送生成一条已验证本地副本的附件消息，再将其状态标为 failed 以进入 retryMessage
    const rawData = new TextEncoder().encode("retry-preserve-old-slot-payload");
    let sendRes!: Awaited<ReturnType<ReturnType<typeof useStore>["sendFile"]>>;
    await act(async () => {
      sendRes = await ui.getStore().sendFile(
        { contact },
        { name: "doc.txt", type: "text/plain", data: rawData },
        { autoDownloadOffline: false },
      );
    });
    const oldSid = sendRes.storageId!;
    const msgList = ui.getStore().messages[String(contact.id)] ?? [];
    const oldMsg = msgList.find((m) => parseAttachmentMessage(m.body)?.storageId === oldSid)!;
    expect(oldMsg).toBeTruthy();

    // 拦截 message_delete / message_delete_conditional 失败，验证 attachment_delete 绝不被调用到 oldSid
    const deletedAttachments: string[] = [];
    invokeInterceptor = async (cmd, args, next) => {
      if ((cmd === "message_delete" || cmd === "message_delete_conditional") && args?.id === oldMsg.id) {
        throw new Error("模拟旧消息删除 I/O 失败");
      }
      if (cmd === "attachment_delete") {
        deletedAttachments.push(String(args?.fileId ?? ""));
      }
      return next(cmd, args);
    };

    // NEW4-P1-03: 拦截 <a>.click() 消除 jsdom 导航报错，同时捕获 5s URL 释放定时器并在桩存活期内清理，杜绝测试后延迟抛出异常
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const scheduledRevokes: Array<ReturnType<typeof setTimeout>> = [];
    const origSetTimeout = globalThis.setTimeout;
    const timeoutSpy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((
      fn: (...a: unknown[]) => void,
      ms?: number,
      ...rest: unknown[]
    ) => {
      if (ms === 5000) {
        const id = origSetTimeout(() => fn(...rest), 5000);
        scheduledRevokes.push(id);
        return id;
      }
      return origSetTimeout(fn, ms, ...rest);
    }) as typeof setTimeout);
    const origCreateUrl = URL.createObjectURL;
    const origRevokeUrl = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => "blob:mock-retry");
    URL.revokeObjectURL = vi.fn();
    try {
      await act(async () => {
        await ui.getStore().retryMessage({ ...oldMsg, status: "failed" });
      });
      expect(deletedAttachments).not.toContain(oldSid);
      expect(activeMock.db.attFiles.has(oldSid)).toBe(true);
    } finally {
      for (const t of scheduledRevokes) clearTimeout(t);
      timeoutSpy.mockRestore();
      clickSpy.mockRestore();
      URL.createObjectURL = origCreateUrl;
      URL.revokeObjectURL = origRevokeUrl;
    }
    ui.unmount();
  }, 30000);

  it("P0-08: 解锁成功重置计数时同步推进 workspaceEpoch，彻底拦截同代次挂起的过期抹除决定", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "EpochGuard",
        email: "",
        passphrase: "RightPass#88",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    const origFpr = activeMock.db.identity!.fingerprint;
    const preEpoch = activeMock.db.workspaceEpoch;
    ui.getStore().lock();

    // 模拟另一标签页累计到第 3 次输错拿到了 preEpoch 决定执行抹除，但在此之前本标签页正确口令解锁成功
    const inc1 = (await activeMock.invoke("failed_unlock_increment", { limit: 3, expectedEpoch: preEpoch })) as {
      workspaceEpoch: string;
    };
    expect(inc1.workspaceEpoch).toBe(preEpoch);

    await act(async () => {
      await ui.getStore().unlock("RightPass#88");
    });
    expect(ui.getStore().unlocked).toBe(true);
    // 解锁重置失败计数必须已推进 workspaceEpoch！
    expect(activeMock.db.workspaceEpoch).not.toBe(preEpoch);
    // 另一标签页拿着旧 preEpoch 发起的 secure_shred_all 必须被严格拒绝！
    await expect(activeMock.invoke("secure_shred_all", { expectedEpoch: preEpoch })).rejects.toThrow(
      /变更|变化|epoch/i,
    );
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    ui.unmount();
  }, 30000);

  it("P0-10 & P1-08: 排空 OOO 遇瞬时写片失败保留未处理分片并在解锁后自动完成；同槽并发分片串行化不倒退 ready；缺元信息不跳过核验", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "Bob", email: "", passphrase: "BobPass#1", curve: "curve25519" });
    });
    const alice = await makePeer("Alice");
    const contact = await act(async () => ui.getStore().addContactFromKey(alice.pub, alice.name));
    const myId = ui.getStore().identity!;

    // 准备 2 分片文件
    const part0 = new Uint8Array(FILE_CHUNK_SIZE).fill(0x41);
    const part1 = new Uint8Array(1024).fill(0x42);
    const full = new Uint8Array(part0.length + part1.length);
    full.set(part0, 0);
    full.set(part1, part0.length);
    const fileSha = toHex(sha256(full));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "two-parts.bin",
      mime: "application/octet-stream",
      size: full.length,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fileKey),
    };
    const c0Enc = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: part0 });
    const c1Enc = encryptFileChunk({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: part1 });
    const c0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId, idx: 0, totalChunks: 2, ...c0Enc };
    const c1: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId, idx: 1, totalChunks: 2, ...c1Enc };

    const sManifest = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, manifest);
    const sC0 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, c0);
    const sC1 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, c1);

    // 1. 先乱序送达两片 OOO 分片
    await act(async () => {
      await ui.getStore().receivePaste(sC0.text, contact.id);
      await ui.getStore().receivePaste(sC1.text, contact.id);
    });
    const oooRowsBefore = [...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"));
    expect(oooRowsBefore).toHaveLength(2);

    // 2. 清单到达并排空 OOO 时，注入 chunk #0 写片瞬时失败 -> 两片 OOO 行必须完好保留在 DB 中！
    let injectedFail = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && args?.index === 0 && !injectedFail) {
        injectedFail = true;
        throw new Error("模拟临时写片磁盘忙");
      }
      return next(cmd, args);
    };
    const rFail = await ui.getStore().receivePaste(sManifest.text, contact.id);
    expect(rFail.errors.length).toBeGreaterThan(0);
    const oooRowsAfterFail = [...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"));
    expect(oooRowsAfterFail).toHaveLength(2);

    // 3. 清除故障并锁屏再解锁 -> 解锁后自动排空残留 OOO 分片并完成 SHA-256 校验落盘！
    invokeInterceptor = null;
    ui.getStore().lock();
    await act(async () => {
      await ui.getStore().unlock("BobPass#1");
    });
    const storageId = deriveLocalStorageId(alice.fpr, fileId, {
      conversationKey: `c:${contact.id}`,
      manifestSha256: fileSha,
    });
    await waitFor(
      () => {
        expect(ui.getStore().fileTransfers[storageId]?.status).toBe("ready");
      },
      { timeout: 10_000 },
    );
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);

    // 4. P0-10 同槽并发分片串行化：慢片 #0 与快片 #1 并发处理绝不可把 ready(2/2) 覆盖回 receiving(1/2)
    const fileId2 = generateFileId();
    const fileKey2 = generateFileKey();
    const manifest2: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fileId2,
      name: "concurrent.bin",
      mime: "application/octet-stream",
      size: full.length,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fileKey2),
    };
    const c20 = encryptFileChunk({ fileKey: fileKey2, fileId: fileId2, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: part0 });
    const c21 = encryptFileChunk({ fileKey: fileKey2, fileId: fileId2, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: part1 });
    const sm2 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, manifest2);
    const sc20 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, { kind: "pigeon-file-chunk", v: 1, fileId: fileId2, idx: 0, totalChunks: 2, ...c20 });
    const sc21 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, { kind: "pigeon-file-chunk", v: 1, fileId: fileId2, idx: 1, totalChunks: 2, ...c21 });
    const sid2 = deriveLocalStorageId(alice.fpr, fileId2, { conversationKey: `c:${contact.id}`, manifestSha256: fileSha });

    await act(async () => {
      await ui.getStore().receivePaste(sm2.text, contact.id);
    });
    let releaseSlowChunk0!: () => void;
    let chunk0Entered = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && args?.fileId === sid2 && args?.index === 0) {
        chunk0Entered = true;
        await new Promise<void>((r) => {
          releaseSlowChunk0 = r;
        });
      }
      return next(cmd, args);
    };
    const p0 = ui.getStore().receivePaste(sc20.text, contact.id);
    await waitFor(() => expect(chunk0Entered).toBe(true));
    const p1 = ui.getStore().receivePaste(sc21.text, contact.id);
    releaseSlowChunk0();
    await act(async () => {
      await Promise.all([p0, p1]);
    });
    expect(ui.getStore().fileTransfers[sid2]?.status).toBe("ready");
    expect(ui.getStore().fileTransfers[sid2]?.completedChunks).toBe(2);

    // 5. P1-08: 磁盘附件 verified=true 但缺失 plainSize/sha256 元信息且内容损坏时，绝不可误判 completedOnDisk=true
    invokeInterceptor = null;
    const fileId3 = generateFileId();
    const manifest3: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fileId3,
      name: "corrupt-meta.bin",
      mime: "application/octet-stream",
      size: 64,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: toHex(sha256(new Uint8Array(64).fill(9))),
      fileKeyB64: b64(generateFileKey()),
    };
    const sid3 = deriveLocalStorageId(alice.fpr, fileId3, { conversationKey: `c:${contact.id}`, manifestSha256: manifest3.sha256 });
    activeMock.db.attFiles.set(sid3, new Uint8Array([1, 2, 3, 4]));
    activeMock.db.attVerified.add(sid3); // verified=true 但无 attMeta(plainSize/sha256)
    const sm3 = await sealControlForReceiver(alice, myId.fingerprint, myId.publicKey, manifest3);
    const rep3 = await ui.getStore().receivePaste(sm3.text, contact.id);
    expect(rep3.completedFile).toBeFalsy();
    expect(rep3.manifestAdded?.storageId).toBe(sid3);
    ui.unmount();
  }, 30000);

  it("P1-07: OOO 分片 upsert 在途挂起期间删除联系人，落盘返回后立即回滚，零孤儿行残留", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "DelRace", email: "", passphrase: "DelRace#1", curve: "curve25519" });
    });
    const peer = await makePeer("TempContact");
    const contact = await act(async () => ui.getStore().addContactFromKey(peer.pub, peer.name));
    const myId = ui.getStore().identity!;

    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const plain = new TextEncoder().encode("late-ooo-chunk");
    const fileSha = toHex(sha256(plain));
    const enc = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: plain });
    const sealed = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 2,
      ...enc,
    });

    let releaseUpsert!: () => void;
    let enteredUpsert = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        enteredUpsert = true;
        await new Promise<void>((r) => {
          releaseUpsert = r;
        });
      }
      return next(cmd, args);
    };

    const oooPromise = ui.getStore().receivePaste(sealed.text, contact.id);
    await waitFor(() => expect(enteredUpsert).toBe(true));
    // 在 OOO upsert 挂起期间删除联系人
    await act(async () => {
      await ui.getStore().deleteContact(contact.id);
    });
    releaseUpsert();
    const rep = await oooPromise;
    expect(rep.errors.length).toBeGreaterThan(0);
    expect(activeMock.db.fileTransfers.size).toBe(0);
    ui.unmount();
  }, 30000);

  it("P1-12: 取消离线导入准确标记 status=cancelled（非会话锁定），且无需锁屏即可立即重导同一文件成功", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "ImportUser", email: "", passphrase: "ImpPass#1", curve: "curve25519" });
    });
    const sender = await makePeer("OffSender");
    const contact = await act(async () => ui.getStore().addContactFromKey(sender.pub, sender.name));
    const myId = ui.getStore().identity!;

    const part0 = new Uint8Array(FILE_CHUNK_SIZE).fill(0x55);
    const part1 = new Uint8Array(512).fill(0x66);
    const full = new Uint8Array(part0.length + part1.length);
    full.set(part0, 0);
    full.set(part1, part0.length);
    const fileSha = toHex(sha256(full));
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "reimport.bin",
      mime: "application/octet-stream",
      size: full.length,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fileKey),
    };
    const sm = await sealControlForReceiver(sender, myId.fingerprint, myId.publicKey, manifest);
    const c0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: part0 });
    const c1 = encryptFileChunk({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: part1 });
    const offlineContent =
      formatOfflineStreamHeader(sm.blocks) +
      formatOfflineStreamChunk({ idx: 0, ...c0 }) +
      formatOfflineStreamChunk({ idx: 1, ...c1 });

    const sid = deriveLocalStorageId(sender.fpr, fileId, {
      conversationKey: `c:${contact.id}`,
      manifestSha256: fileSha,
    });

    // 第 1 次导入在写入第 0 片时触发用户取消
    let releasePut0!: () => void;
    let put0Hit = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && args?.fileId === sid && args?.index === 0 && !put0Hit) {
        put0Hit = true;
        await new Promise<void>((r) => {
          releasePut0 = r;
        });
      }
      return next(cmd, args);
    };
    const firstImport = ui.getStore().importOfflineEncryptedFile(offlineContent, contact.id);
    await waitFor(() => expect(put0Hit).toBe(true));
    act(() => {
      ui.getStore().cancelFileTransfer(sid);
    });
    await act(async () => {
      releasePut0();
      await expect(firstImport).rejects.toThrow("已取消导入");
    });
    expect(ui.getStore().fileTransfers[sid]?.status).toBe("cancelled");
    expect(ui.getStore().fileTransfers[sid]?.error).toBe("已取消导入");
    expect(ui.getStore().fileTransfers[sid]?.error).not.toContain("锁定");

    // 紧接着不锁屏、不刷新，立刻重导同一离线文件必须直接成功并完成校验！
    invokeInterceptor = null;
    await act(async () => {
      await ui.getStore().importOfflineEncryptedFile(offlineContent, contact.id);
    });
    expect(ui.getStore().fileTransfers[sid]?.status).toBe("ready");
    expect(activeMock.db.attVerified.has(sid)).toBe(true);
    ui.unmount();
  }, 30000);

  it("P1-21: 旧无序 WS 服务端永久丢失 ACK A 回执时，ACK B 超时不重武装计数，ACK C 立即确认成功", async () => {
    vi.useFakeTimers();
    try {
      let socketHandlers: {
        onopen: (() => void) | null;
        onmessage: ((ev: { data: unknown }) => void) | null;
        onclose: (() => void) | null;
        onerror: (() => void) | null;
      } | null = null;
      const sentAcks: Array<{ queue_ids: string[]; ack_seq?: number }> = [];

      const client = new RoomClient({
        url: "https://legacy-room.example.com",
        preferredTransport: "ws",
        identity: {
          getFingerprint: () => "a".repeat(40),
          getPgpPublicKey: () => "PUB",
          getBundle: () => null,
          canSign: () => true,
        },
        handlers: {},
        getToken: () => "tok-legacy",
        setToken: () => {},
        fetchImpl: (async () =>
          new Response(
            JSON.stringify({
              ok: true,
              kind: "pigeon-room",
              protocol: 2,
              mode: "dm",
              room_name: "LegacyAckRoom",
              requires_secret: false,
              transport: ["ws"],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )) as typeof fetch,
        socketFactory: () => {
          const sock = {
            readyState: 1,
            onopen: null as (() => void) | null,
            onmessage: null as ((ev: { data: unknown }) => void) | null,
            onclose: null as (() => void) | null,
            onerror: null as (() => void) | null,
            send: (raw: string) => {
              const msg = JSON.parse(raw) as { type: string; queue_ids?: string[]; ack_seq?: number };
              if (msg.type === "resume") {
                sock.onmessage?.({
                  data: JSON.stringify({
                    type: "auth_ok",
                    token: "tok-legacy",
                    room: { mode: "dm", name: "LegacyAckRoom", max_members: 2, members: [] },
                    online: [],
                  }),
                });
              } else if (msg.type === "ack") {
                sentAcks.push({ queue_ids: msg.queue_ids ?? [], ack_seq: msg.ack_seq });
                // 模拟旧服务端：
                // - 第 1 次 ACK A 永久丢失回执（不回复）
                // - 第 2 次 ACK B 回复无 ack_seq 的 ack_ok
                // - 第 3 次 ACK C 回复无 ack_seq 的 ack_ok
                if (sentAcks.length >= 2) {
                  queueMicrotask(() => {
                    sock.onmessage?.({ data: JSON.stringify({ type: "ack_ok", acked: 1 }) });
                  });
                }
              }
            },
            close: () => {},
          };
          socketHandlers = sock;
          queueMicrotask(() => {
            sock.onopen?.();
            sock.onmessage?.({ data: JSON.stringify({ type: "hello", nonce: "n1" }) });
          });
          return sock;
        },
      });

      client.connect();
      await vi.advanceTimersByTimeAsync(10);
      expect(client.status).toBe("online");
      expect(socketHandlers).toBeTruthy();

      // ACK A：永久丢回执，1500ms 超时
      const ackA = client.ack(["q1"]);
      await vi.advanceTimersByTimeAsync(1500);
      await ackA;

      // ACK B：收到旧服务端无 ack_seq 回执被保守跳过，1500ms 超时但绝不重武装 timedOutWsAckCount！
      const ackB = client.ack(["q2"]);
      await vi.advanceTimersByTimeAsync(1500);
      await ackB;

      // ACK C：应在毫秒级立即完成，绝不因级联超时再等 1500ms！
      let cDone = false;
      const ackC = client.ack(["q3"]).then(() => {
        cDone = true;
      });
      await vi.advanceTimersByTimeAsync(20);
      expect(cDone).toBe(true);
      await ackC;
      client.disconnect();
    } finally {
      vi.useRealTimers();
    }
  });

  it("P0-01 / P0-02 / P1-13 / P1-28 / P1-29 / NEW-P2-01 全面收口契约验证", async () => {
    // 1. NEW-P2-01: mockTauriDb 严格校验 message_update_body 代次与 identity_save 指纹保护
    const gen1 = await pgp.generateIdentity({ name: "Id1", email: "", passphrase: "Pass1#123", curve: "curve25519" });
    const gen2 = await pgp.generateIdentity({ name: "Id2", email: "", passphrase: "Pass2#123", curve: "curve25519" });
    await activeMock.invoke("identity_create_if_empty", {
      identity: {
        name: "Id1",
        email: "",
        publicKey: gen1.publicKey,
        privateKey: gen1.privateKey,
        fingerprint: gen1.fingerprint.toLowerCase(),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: '{"v":1}',
        createdAt: 1,
      },
    });
    await expect(
      activeMock.invoke("identity_save", {
        identity: {
          name: "Id2",
          email: "",
          publicKey: gen2.publicKey,
          privateKey: gen2.privateKey,
          fingerprint: gen2.fingerprint.toLowerCase(),
          curve: "curve25519",
          hasPassphrase: true,
          pqKeys: '{"v":1}',
          createdAt: 2,
        },
      }),
    ).rejects.toThrow(/其他身份|拒绝/);
    await expect(
      activeMock.invoke("message_update_body", { id: 1, body: "x", expectedEpoch: "wrong-epoch" }),
    ).rejects.toThrow(/变更|变化|epoch/i);

    // 2. P0-01: 既无独立主口令证明又无 PQ 密钥环的旧身份遇到解密失败时保守拒绝计数/抹除
    activeMock.reset();
    await activeMock.invoke("identity_create_if_empty", {
      identity: {
        name: "LegacyNoVerifier",
        email: "",
        publicKey: gen1.publicKey,
        privateKey: gen1.privateKey,
        fingerprint: gen1.fingerprint.toLowerCase(),
        curve: "curve25519",
        hasPassphrase: true,
        pqKeys: null,
        createdAt: 1,
      },
    });
    activeMock.db.settings.set(FAILED_WIPE_LIMIT_KEY, "1");
    const uiLeg = renderStore();
    await waitFor(() => expect(uiLeg.getStore().ready).toBe(true));
    await expect(uiLeg.getStore().unlock("WrongPass#99")).rejects.toThrow(/缺少独立主口令校验锚点|暂停自动计数/);
    expect(activeMock.db.identity?.fingerprint).toBe(gen1.fingerprint.toLowerCase());
    uiLeg.unmount();

    // 3. P0-01 + P0-02 + P1-28: setWipePassphrase 回填主口令证明；changePass 二次写配置失败强制锁定；外层 v1 + 内层 v2 备份被拒
    activeMock.reset();
    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().createIdentity({ name: "User2", email: "", passphrase: "InitPass#1", curve: "curve25519" });
    });
    activeMock.db.settings.delete(PRIMARY_PASSPHRASE_VERIFIER_KEY);
    await act(async () => {
      await ui2.getStore().setWipePassphrase("InitPass#1", "BackupErase#9");
    });
    expect(activeMock.db.settings.get(PRIMARY_PASSPHRASE_VERIFIER_KEY)).toBeTruthy();

    // P1-28: 构造外层 v=1 + 内层 v=2 跨版本备份 -> 必须被拒绝
    const salt = randomSeed(16);
    const nonce = randomSeed(24);
    const keyMat = await crypto.subtle.importKey("raw", new TextEncoder().encode("BakPass#1"), "PBKDF2", false, [
      "deriveBits",
    ]);
    const keyBits = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100_000 }, keyMat, 256),
    );
    const innerMismatch = JSON.stringify({ v: 2, kind: "pigeon-full-backup-payload", identity: { privateKey: "x" } });
    const ct = aeadEncrypt(keyBits, nonce, new TextEncoder().encode(innerMismatch));
    const mismatchedBackup = JSON.stringify({
      v: 1,
      kind: "pigeon-full-backup",
      enc: "PBKDF2-SHA256/XChaCha20-Poly1305",
      iters: 100_000,
      salt: b64(salt),
      nonce: b64(nonce),
      ct: b64(ct),
    });
    await expect(ui2.getStore().importFullBackup(mismatchedBackup, "BakPass#1")).rejects.toThrow(/版本号不一致/);

    // P0-02: changePass 在 identity_update_guarded 成功后 settings_batch_set_guarded 失败 -> 强制锁定会话
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_batch_set_guarded") {
        throw new Error("模拟跨窗口代次变更冲突");
      }
      return next(cmd, args);
    };
    await act(async () => {
      await expect(ui2.getStore().changePass("InitPass#1", "NewPass#2")).rejects.toThrow(/代次变更冲突/);
    });
    expect(ui2.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);

    // 4. P1-29: 历史同 groupId 不同 URL 的两个群房间在解锁时自动拆分重映射
    invokeInterceptor = null;
    await act(async () => {
      await ui2.getStore().unlock("NewPass#2");
    });
    const ep1: RoomEndpoint = {
      id: "ep_1",
      url: "https://room.example.com/TeamA",
      secret: "",
      mode: "group",
      name: "TeamA",
      transport: "http",
      contactId: null,
      groupId: "rmg_legacy_collide",
      createdAt: 100,
    };
    const ep2: RoomEndpoint = {
      id: "ep_2",
      url: "https://room.example.com/teama",
      secret: "",
      mode: "group",
      name: "teama",
      transport: "http",
      contactId: null,
      groupId: "rmg_legacy_collide",
      createdAt: 101,
    };
    // 写入旧版明文冲突端点并重锁重解触发解锁期迁移
    activeMock.db.settings.set("roomEndpoints", JSON.stringify([ep1, ep2]));
    ui2.getStore().lock();
    await act(async () => {
      await ui2.getStore().unlock("NewPass#2");
    });
    const migratedEps = ui2.getStore().roomEndpoints;
    expect(migratedEps).toHaveLength(2);
    expect(migratedEps[0].groupId).not.toBe(migratedEps[1].groupId);

    // 5. P1-13: AttachmentDescriptor 持久保留 deliveryKind，MessageBubble 准确区分已触发浏览器下载与已导出密文文件
    const blobDesc = encodeAttachmentMessage({
      fileId: generateFileId(),
      name: "a.bin",
      mime: "application/octet-stream",
      size: 10,
      sha256: "a".repeat(64),
      totalChunks: 1,
      deliveryKind: "blob-download",
    });
    const nativeDesc = encodeAttachmentMessage({
      fileId: generateFileId(),
      name: "b.bin",
      mime: "application/octet-stream",
      size: 10,
      sha256: "b".repeat(64),
      totalChunks: 1,
      deliveryKind: "native",
    });
    expect(parseAttachmentMessage(blobDesc)?.deliveryKind).toBe("blob-download");
    expect(parseAttachmentMessage(nativeDesc)?.deliveryKind).toBe("native");

    const mkMsg = (id: number, body: string): Message => ({
      id,
      contactId: 1,
      groupId: null,
      direction: "out",
      body,
      msgId: `m_${id}`,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: null,
      createdAt: Date.now(),
    });
    ui2.unmount();

    render(
      <StoreProvider>
        <MessageBubble message={mkMsg(1, blobDesc)} />
        <MessageBubble message={mkMsg(2, nativeDesc)} />
      </StoreProvider>,
    );
    expect(screen.getByText("已触发浏览器下载")).toBeTruthy();
    expect(screen.getByText("已导出密文文件")).toBeTruthy();
  }, 30000);

  it("Round-5 NEW3-P0-03 & NEW4-P1-01 & P0-10/P0-11: 后端代次冲突拒绝第二次日志写绝不返回成功/ACK；重复清单重投立即重试 OOO 排空；终验恢复后彻底清零 OOO 行", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "R5User", email: "", passphrase: "R5Pass#123", curve: "curve25519" });
    });
    const peer = await makePeer("R5Peer");
    const contact = await act(async () => ui.getStore().addContactFromKey(peer.pub, peer.name));
    const myId = ui.getStore().identity!;

    // 1. NEW3-P0-03: 本地未锁屏，但后端在第二次 persistIncomingTransfer 前被另一会话推进了 workspaceEpoch -> 必须拒绝、不产生 receiving、addedCount=0、errors>0
    const m1: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: generateFileId(),
      name: "rev-conflict.bin",
      mime: "application/octet-stream",
      size: 64,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: toHex(sha256(new Uint8Array(64))),
      fileKeyB64: b64(generateFileKey()),
    };
    const sm1 = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, m1);
    let upsertCalls = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        upsertCalls += 1;
        if (upsertCalls === 2) {
          // 推进真实 mock 后端代次（不调用本地 lock()），使第二次 upsert 因代次不匹配被存储层拒绝
          await activeMock.invoke("settings_batch_set_guarded", {
            entries: [{ key: "probe_rev", value: "2" }],
            expectedEpoch: activeMock.db.workspaceEpoch,
            advanceEpoch: true,
          });
        }
      }
      return next(cmd, args);
    };
    let revRep!: Awaited<ReturnType<ReturnType<typeof useStore>["receivePaste"]>>;
    await act(async () => {
      revRep = await ui.getStore().receivePaste(sm1.text, contact.id);
    });
    expect(upsertCalls).toBe(2);
    expect(revRep.addedCount).toBe(0);
    expect(revRep.errors.length).toBeGreaterThan(0);
    expect(Object.keys(ui.getStore().fileTransfers)).toHaveLength(0);

    // 重新对齐当前工作区代次后测试场景 2 & 3
    invokeInterceptor = null;
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("R5Pass#123");
    });

    // 2. P0-10/P0-11 & NEW4-P1-01: 先达 2 片 OOO -> 清单首达时 chunk #0 写失败 -> 在线重投同一清单必须真正重试排空；
    //    随后在 attachment_mark_verified 失败一次后重启解锁恢复，验证 ready 且所有 OOO 行彻底清零！
    const p0 = new Uint8Array(FILE_CHUNK_SIZE).fill(0x21);
    const p1 = new Uint8Array(256).fill(0x22);
    const full = new Uint8Array(p0.length + p1.length);
    full.set(p0, 0);
    full.set(p1, p0.length);
    const sha = toHex(sha256(full));
    const fid = generateFileId();
    const fkey = generateFileKey();
    const m2: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fid,
      name: "ooo-retire.bin",
      mime: "application/octet-stream",
      size: full.length,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: sha,
      fileKeyB64: b64(fkey),
    };
    const e0 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 0, totalChunks: 2, fileSha256: sha, plaintext: p0 });
    const e1 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 1, totalChunks: 2, fileSha256: sha, plaintext: p1 });
    const sm2 = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, m2);
    const sc0 = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 0, totalChunks: 2, ...e0 });
    const sc1 = await sealControlForReceiver(peer, myId.fingerprint, myId.publicKey, { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 1, totalChunks: 2, ...e1 });

    await act(async () => {
      await ui.getStore().receivePaste(sc0.text, contact.id);
      await ui.getStore().receivePaste(sc1.text, contact.id);
    });

    // 首次投递清单：chunk #0 写片失败 1 次；紧接着第二次在线重投同一清单：chunk #0 必须被重试，并令 attachment_mark_verified 失败 1 次
    let put0Attempts = 0;
    let markVerifiedFailedOnce = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && args?.index === 0) {
        put0Attempts += 1;
        if (put0Attempts === 1) throw new Error("首轮临时写片失败");
      }
      if (cmd === "attachment_mark_verified" && !markVerifiedFailedOnce) {
        markVerifiedFailedOnce = true;
        throw new Error("首次终验标写失败");
      }
      return next(cmd, args);
    };
    const rFirst = await ui.getStore().receivePaste(sm2.text, contact.id);
    expect(rFirst.errors.length).toBeGreaterThan(0);
    expect(put0Attempts).toBe(1);

    // 不重启，直接重投同一清单 -> 必须真正重试排空（put0Attempts 从 1 增至 2），不会提前按 duplicate 静默跳过！
    const rRetry = await ui.getStore().receivePaste(sm2.text, contact.id);
    expect(put0Attempts).toBe(2);
    expect(rRetry.errors.length).toBeGreaterThan(0); // 因 markVerifiedFailedOnce 触发

    // 恢复正常存储并锁屏重开两次 -> 自动完成终验且残留 OOO 行彻底清零（NEW4-P1-01）！
    invokeInterceptor = null;
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("R5Pass#123");
    });
    const sid = deriveLocalStorageId(peer.fpr, fid, { conversationKey: `c:${contact.id}`, manifestSha256: sha });
    await waitFor(() => expect(ui.getStore().fileTransfers[sid]?.status).toBe("ready"), { timeout: 10_000 });
    await waitFor(() => {
      expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
    });
    expect(activeMock.db.attVerified.has(sid)).toBe(true);
    ui.unmount();
  }, 30000);

  it("Round-5 NEW4-P1-02 & NEW4-P2-01 & NEW3-P0-02 & P0-03 & NEW-P2-01: 冲突建群失败下次离线重启自动重试；deliveryKind 原子持久化；__EMPTY__ 守卫与缺失锚点保护", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "MigU", email: "", passphrase: "MigPass#1", curve: "curve25519" });
    });

    // 1. NEW4-P1-02: 两个不同 URL 碰撞同 groupId，首次解锁 group_upsert 失败时不提前落盘重映射，下次离线重开成功补齐 2 个群！
    await activeMock.invoke("group_upsert", {
      group: { id: "rmg_dup", name: "Team", creator: "", members: [], createdAt: 1 },
    });
    const epA: RoomEndpoint = {
      id: "ep_a",
      url: "https://room.example.com/Team",
      secret: "",
      mode: "group",
      name: "Team",
      transport: "http",
      contactId: null,
      groupId: "rmg_dup",
      createdAt: 10,
    };
    const epB: RoomEndpoint = {
      id: "ep_b",
      url: "https://room.example.com/team",
      secret: "",
      mode: "group",
      name: "team",
      transport: "http",
      contactId: null,
      groupId: "rmg_dup",
      createdAt: 11,
    };
    activeMock.db.settings.set("roomEndpoints", JSON.stringify([epA, epB]));
    act(() => ui.getStore().lock());

    let groupUpsertAttempts = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "group_upsert") {
        groupUpsertAttempts += 1;
        if (groupUpsertAttempts === 1) throw new Error("首次建群临时失败");
      }
      return next(cmd, args);
    };
    await act(async () => {
      await ui.getStore().unlock("MigPass#1");
    });
    expect(groupUpsertAttempts).toBe(1);
    expect(activeMock.db.groups).toHaveLength(1);

    // 恢复正常，离线锁屏重开 -> 自动重试建群并拆分出 2 个独立 groupId 且 2 个群均存在！
    invokeInterceptor = null;
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("MigPass#1");
    });
    expect(ui.getStore().roomEndpoints).toHaveLength(2);
    const gids = new Set(ui.getStore().roomEndpoints.map((e) => e.groupId));
    expect(gids.size).toBe(2);
    for (const gid of gids) {
      expect(activeMock.db.groups.some((g) => g.id === gid)).toBe(true);
    }

    // 2. NEW4-P2-01: 离线发送即便后续 message_update_body 不可用，初始消息已原子写入 deliveryKind，重启后完整保留！
    const peer = await makePeer("OffPeer");
    const contact = await act(async () => ui.getStore().addContactFromKey(peer.pub, peer.name));
    const origShowSave = (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker;
    (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker = vi.fn().mockResolvedValue({
      name: "saved.pigeon-file",
      createWritable: async () => ({
        write: async () => {},
        close: async () => {},
        abort: async () => {},
      }),
    });
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_update_body") throw new Error("禁用二次改体");
      return next(cmd, args);
    };
    try {
      await act(async () => {
        await ui.getStore().sendFile(
          { contact },
          { name: "atomic.txt", type: "text/plain", data: new TextEncoder().encode("atomic-delivery-kind") },
        );
      });
    } finally {
      (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker = origShowSave;
      invokeInterceptor = null;
    }
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("MigPass#1");
    });
    const reopenedMsgs = ui.getStore().messages[String(contact.id)] ?? [];
    const savedAtt = parseAttachmentMessage(reopenedMsgs[reopenedMsgs.length - 1]?.body ?? "");
    expect(savedAtt?.deliveryKind).toBe("fsa");

    // 3. P0-03: 缺失独立主口令锚点与 PQ 密钥环的旧身份在命中备用抹除口令路径时同样保守拒绝抹除
    const savedFpr = activeMock.db.identity!.fingerprint;
    activeMock.db.identity = { ...activeMock.db.identity!, pqKeys: null };
    activeMock.db.settings.delete(PRIMARY_PASSPHRASE_VERIFIER_KEY);
    activeMock.db.settings.set(WIPE_VERIFIER_KEY, await createWipeVerifier("ErasePass#9"));
    act(() => ui.getStore().lock());
    await expect(ui.getStore().unlock("ErasePass#9")).rejects.toSatisfy((e: unknown) => pgp.isKeyringCorruptedError(e));
    expect(activeMock.db.identity?.fingerprint).toBe(savedFpr);

    // 4. NEW3-P0-02 & NEW-P2-01: __EMPTY__ 守卫在有身份时必须拒绝，空库时允许；空库下传入过期非空代次必须被拒绝！
    await expect(activeMock.invoke("secure_shred_all", { expectedEpoch: "__EMPTY__" })).rejects.toThrow(/变更|中止/);
    expect(activeMock.db.identity?.fingerprint).toBe(savedFpr);
    const staleEp = activeMock.db.workspaceEpoch;
    activeMock.reset();
    await expect(activeMock.invoke("message_update_body", { id: 1, body: "x", expectedEpoch: staleEp })).rejects.toThrow(
      /变化|变更|epoch/i,
    );
    await expect(activeMock.invoke("secure_shred_all", { expectedEpoch: "__EMPTY__" })).resolves.toEqual({
      floor: expect.any(Number),
      sessionRev: expect.any(Number),
      pqSessionRev: expect.any(Number),
    });
    ui.unmount();
  }, 30000);
});
