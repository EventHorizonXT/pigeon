// @vitest-environment jsdom
// GPT-6.3 Astra 五轮复审专项回归测试：
// 覆盖 NEW5-P0-01（同 fileId 多文件 OOO 归属隔离）、NEW5-P0-03（未绑定旧清理标记防误删与非破坏性跳过）、
// NEW5-P1-01（第二次 persistIncomingTransfer 被拒后立即重投绝不误发重复 ACK）、
// NEW5-P1-02（changePass / rotateKeys 末次门禁重读失败必须强制锁定 Store 与 PGP）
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
import { b64, toHex, unprotectKeyring } from "../lib/bundle";
import { deriveLocalDek, encryptLocalString } from "../lib/localCrypto";
import { splitMessage, randomMsgId } from "../lib/envelope";
import {
  FILE_CHUNK_SIZE,
  deriveLocalStorageId,
  encryptFileChunk,
  generateFileId,
  generateFileKey,
  type FileChunkPayload,
  type FileManifestPayload,
} from "../lib/fileTransfer";
import { StoreProvider, useStore } from "../lib/store";
import App from "../App";

function renderStore() {
  let ctx!: ReturnType<typeof useStore>;
  function Probe() {
    ctx = useStore();
    return null;
  }
  const utils = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  return { ...utils, getStore: () => ctx };
}

function relayDmContextId(fprA: string, fprB: string): string {
  const [a, b] = [fprA.toLowerCase(), fprB.toLowerCase()].sort();
  return `relay-dm:${a}:${b}`;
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

async function sealControlForRelayDm(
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
    roomId: relayDmContextId(sender.fpr, receiverFpr),
    recipients: [receiverFpr.toLowerCase()],
    ts: Date.now(),
  });
  const ct = await pgp.encryptAndSignWithKey(body, receiverPubKey, sender.priv);
  const blocks = splitMessage(ct, { chunkSize: 6000, msgId }).map((b) => b.text);
  return { msgId, text: blocks.join("\n\n"), blocks };
}

/** 轻量级内存 WebSocket 替身，驱动真实 RelayClient 收发帧与批量 ACK 观测 */
class FakeRelayWebSocket {
  static latest: FakeRelayWebSocket | null = null;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  readonly ackedIds: number[] = [];
  readonly sentFrames: Array<Record<string, unknown>> = [];
  closed = false;

  constructor(public readonly url: string) {
    FakeRelayWebSocket.latest = this;
    queueMicrotask(() => {
      if (this.closed) return;
      this.onopen?.();
      this.emit({ type: "hello", nonce: "relay-nonce-1", server_name: "TestRelay" });
    });
  }

  emit(frame: Record<string, unknown>) {
    if (this.closed) return;
    this.onmessage?.({ data: JSON.stringify(frame) });
  }

  send(raw: string) {
    const frame = JSON.parse(raw) as Record<string, unknown>;
    this.sentFrames.push(frame);
    if (frame.type === "auth" || frame.type === "register" || frame.type === "resume") {
      queueMicrotask(() => {
        if (this.closed) return;
        this.emit({ type: "auth_ok", token: "relay-tok-1" });
      });
    } else if (frame.type === "ack" && Array.isArray(frame.ids)) {
      for (const id of frame.ids) {
        if (typeof id === "number") this.ackedIds.push(id);
      }
    }
  }

  close() {
    this.closed = true;
    this.onclose?.();
  }
}

describe("Pigeon Round-5 专项对抗回归（NEW5-P0-01 / P0-03 / P1-01 / P1-02）", () => {
  const OriginalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    activeMock = createMockTauriDb();
    invokeInterceptor = null;
    FakeRelayWebSocket.latest = null;
    localStorage.clear();
    sessionStorage.clear();
    pgp.lockIdentity();
  });

  afterEach(() => {
    invokeInterceptor = null;
    globalThis.WebSocket = OriginalWebSocket;
    cleanup();
    pgp.lockIdentity();
    localStorage.clear();
    sessionStorage.clear();
  });

  it("NEW5-P0-01: 同发送者同 fileId 的文件 A 终验成功时，绝不删除文件 B 已确认缓冲的 OOO 分片（含同片号碰撞与跨重启恢复）", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobShared");
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));

    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "a@r5.test", passphrase: "AlicePass#1", curve: "curve25519" });
    });
    const myId = ui.getStore().identity!;
    const bobContact = await act(async () => ui.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui.getStore().relayStatus).toBe("online"));
    const ws = FakeRelayWebSocket.latest!;

    // 场景 1：完全复现五轮报告顺序 —— 同发送者、同 fileId，A 与 B 内容/摘要/密钥各异
    const sharedFileId = generateFileId();
    const bytesA = new Uint8Array(64).fill(0x41);
    const bytesB = new Uint8Array(64).fill(0x42);
    const shaA = toHex(sha256(bytesA));
    const shaB = toHex(sha256(bytesB));
    const keyA = generateFileKey();
    const keyB = generateFileKey();
    const sidA = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
    const sidB = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaB });
    expect(sidA).not.toBe(sidB);

    const encA0 = encryptFileChunk({ fileKey: keyA, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });
    const encB0 = encryptFileChunk({ fileKey: keyB, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaB, plaintext: bytesB });

    const manifestA: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "file-a.bin",
      mime: "application/octet-stream",
      size: bytesA.byteLength,
      sha256: shaA,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyA),
    };
    const manifestB: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "file-b.bin",
      mime: "application/octet-stream",
      size: bytesB.byteLength,
      sha256: shaB,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyB),
    };

    const msgChunkB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId,
      idx: 0,
      totalChunks: 1,
      ...encB0,
    });
    const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, manifestA);
    const msgChunkA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId,
      idx: 0,
      totalChunks: 1,
      ...encA0,
    });
    const msgManifestB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, manifestB);

    // 1. B 的分片先于清单到达 -> ACK 1 且落盘 1 条 OOO 缓冲
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkB.msgId, blocks: msgChunkB.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(ws.ackedIds).toContain(1));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(1);

    // 2. A 的清单到达 -> 不应破坏或误删 B 的 OOO 缓冲
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifestA.msgId, blocks: msgManifestA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(ws.ackedIds).toContain(2));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(1);

    // 3. A 的分片到达 -> A 终验通过，但 B 的已确认 OOO 分片必须原样留存（绝不能被清成 0！）
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 3 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    await waitFor(() => expect(ws.ackedIds).toContain(3));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(1);

    // 4. B 的清单到达 -> 立即消费留存的 B 分片并完成校验，最终双文件均 verified 且 0 条 OOO 残留
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifestB.msgId, blocks: msgManifestB.blocks, queue_id: 4 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidB)).toBe(true));
    await waitFor(() => expect(ws.ackedIds).toContain(4));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
    expect(activeMock.db.fileTransfers.size).toBe(0);

    // 场景 2：同 fileId 同片号（idx=0）的两个分片均先于清单到达 + A 首次 attachment_mark_verified 失败 + 跨锁屏重开
    const sharedFileId2 = generateFileId();
    const bytesC = new Uint8Array(64).fill(0x43);
    const bytesD = new Uint8Array(64).fill(0x44);
    const shaC = toHex(sha256(bytesC));
    const shaD = toHex(sha256(bytesD));
    const keyC = generateFileKey();
    const keyD = generateFileKey();
    const sidC = deriveLocalStorageId(bob.fpr, sharedFileId2, { conversationKey: `c:${bobCid}`, manifestSha256: shaC });
    const sidD = deriveLocalStorageId(bob.fpr, sharedFileId2, { conversationKey: `c:${bobCid}`, manifestSha256: shaD });
    const encC0 = encryptFileChunk({ fileKey: keyC, fileId: sharedFileId2, idx: 0, totalChunks: 1, fileSha256: shaC, plaintext: bytesC });
    const encD0 = encryptFileChunk({ fileKey: keyD, fileId: sharedFileId2, idx: 0, totalChunks: 1, fileSha256: shaD, plaintext: bytesD });

    const pChunkD = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId2,
      idx: 0,
      totalChunks: 1,
      ...encD0,
    });
    const pChunkC = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId2,
      idx: 0,
      totalChunks: 1,
      ...encC0,
    });
    const pManifestC = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId2,
      name: "file-c.bin",
      mime: "application/octet-stream",
      size: bytesC.byteLength,
      sha256: shaC,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyC),
    });
    const pManifestD = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId2,
      name: "file-d.bin",
      mime: "application/octet-stream",
      size: bytesD.byteLength,
      sha256: shaD,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyD),
    });

    await act(async () => {
      await ui.getStore().receivePaste(pChunkD.text, bobCid);
      await ui.getStore().receivePaste(pChunkC.text, bobCid);
    });
    // 同 fileId 同 idx=0 的两条不同分片必须各自独立落盘，零覆盖！
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(2);

    // 注入 C 的首次 attachment_mark_verified 失败
    let failCMarkOnce = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidC && failCMarkOnce) {
        failCMarkOnce = false;
        throw new Error("模拟 C 终验标记瞬时失败");
      }
      return next(cmd, args);
    };
    const rC = await act(async () => ui.getStore().receivePaste(pManifestC.text, bobCid));
    invokeInterceptor = null;
    expect(rC.errors.length).toBeGreaterThan(0);
    expect(activeMock.db.attVerified.has(sidC)).toBe(false);

    // 锁屏重开：C 自动完成终验并仅清理 C 自己的 OOO 行，D 的 OOO 行必须完好留存！
    act(() => ui.getStore().lock());
    await act(async () => {
      await ui.getStore().unlock("AlicePass#1");
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidC)).toBe(true));
    await waitFor(() => expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(1));

    // 补发 D 清单：D 消费自己保留的 OOO 分片完成校验，最终 0 残留
    await act(async () => {
      await ui.getStore().receivePaste(pManifestD.text, bobCid);
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidD)).toBe(true));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
    expect(activeMock.db.fileTransfers.size).toBe(0);
    ui.unmount();
  });

  it("NEW5-P0-03: 已有身份工作区遇到旧版未绑定目标的纯文本 pending_wipe_retry 时拒绝自动清理，支持非破坏性跳过恢复；空库保留 __EMPTY__ 清理", async () => {
    // 1. 创建正常身份并锁定卸载
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    await act(async () => {
      await ui1.getStore().createIdentity({ name: "AliceOwner", email: "owner@r5.test", passphrase: "OwnerPass#1", curve: "curve25519" });
    });
    const origFpr = ui1.getStore().identity!.fingerprint;
    act(() => ui1.getStore().lock());
    ui1.unmount();

    // 2. 注入旧版无 targetEpoch / 无 targetFingerprint 的纯文本残留清理标记
    localStorage.setItem("pigeon_pending_wipe_retry", "旧版中断清理遗留文本");

    const destructiveCalls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "secure_shred_all" || cmd === "wipe_all") {
        destructiveCalls.push({ cmd, args });
      }
      return next(cmd, args);
    };

    // 3. 重新挂载完整 <App />，验证停留在错误恢复页且露出非破坏性跳过按钮
    const appUi = render(<App />);
    await waitFor(() => expect(screen.getByRole("button", { name: /忽略旧清理标记并继续打开/ })).toBeTruthy());

    // 点击普通「重新读取」绝不套用当前 workspaceEpoch 误删当前身份！
    fireEvent.click(screen.getByRole("button", { name: /重新读取/ }));
    await waitFor(() => expect(screen.getByRole("button", { name: /忽略旧清理标记并继续打开/ })).toBeTruthy());
    expect(destructiveCalls).toHaveLength(0);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBe("旧版中断清理遗留文本");

    // 4. 点击非破坏性「忽略旧清理标记并继续打开」：清除旧标记并安全回到锁屏门禁，身份完好无损
    fireEvent.click(screen.getByRole("button", { name: /忽略旧清理标记并继续打开/ }));
    await waitFor(() => expect(screen.getByLabelText("访问口令")).toBeTruthy());
    expect(destructiveCalls).toHaveLength(0);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBeNull();
    appUi.unmount();

    // 验证用原口令可正常解锁原身份
    const uiCheck = renderStore();
    await waitFor(() => expect(uiCheck.getStore().ready).toBe(true));
    await act(async () => {
      await uiCheck.getStore().unlock("OwnerPass#1");
    });
    expect(uiCheck.getStore().unlocked).toBe(true);
    expect(uiCheck.getStore().identity?.fingerprint).toBe(origFpr);
    uiCheck.unmount();

    // 5. 对照：若本机确为空库（phase-1 已删身份，需 phase-2 清理磁盘附件），旧纯文本标记仍携 "__EMPTY__" 守卫正常执行清理
    activeMock = createMockTauriDb();
    destructiveCalls.length = 0;
    localStorage.setItem("pigeon_pending_wipe_retry", "空库二阶段附件清理重试");
    const uiEmpty = renderStore();
    await waitFor(() => expect(uiEmpty.getStore().initState).toBe("error"));
    expect(uiEmpty.getStore().pendingWipeUnbound).toBe(false);
    act(() => uiEmpty.getStore().retryInit());
    await waitFor(() => expect(uiEmpty.getStore().initState).toBe("ready"));
    expect(destructiveCalls).toHaveLength(1);
    expect(destructiveCalls[0].cmd).toBe("secure_shred_all");
    expect(destructiveCalls[0].args?.expectedEpoch).toBe("__EMPTY__");
    expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBeNull();
    uiEmpty.unmount();
  });

  it("NEW5-P1-01: message_add 后第二次 persistIncomingTransfer 被代次冲突拒绝时，立即重投同一清单绝不提前判定重复并发 ACK", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobJournal");
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "a@j.test", passphrase: "AlicePass#1", curve: "curve25519" });
    });
    const myId = ui.getStore().identity!;
    const bobContact = await act(async () => ui.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui.getStore().relayStatus).toBe("online"));
    const ws = FakeRelayWebSocket.latest!;

    const fileId = generateFileId();
    const bytes = new Uint8Array(64).fill(0x55);
    const sha = toHex(sha256(bytes));
    const fileKey = generateFileKey();
    const sid = deriveLocalStorageId(bob.fpr, fileId, { conversationKey: `c:${bobCid}`, manifestSha256: sha });
    const enc0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: bytes });
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "retry-journal.bin",
      mime: "application/octet-stream",
      size: bytes.byteLength,
      sha256: sha,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(fileKey),
    };
    const msgManifest = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, manifest);
    const msgChunk = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 1,
      ...enc0,
    });

    // 模拟：首次 file_transfer_upsert 成功（msgId=0），message_add 成功后后端工作区代次已漂移，导致后续 upsert 持续代次冲突
    let upsertCalls = 0;
    let rejectStaleEpoch = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        upsertCalls += 1;
        if (upsertCalls >= 2 && rejectStaleEpoch) {
          throw new Error("工作区代次已变更，拒绝过时写入");
        }
      }
      return next(cmd, args);
    };

    // 第 1 次经真实中继投递清单（queue_id=101）：第二次 upsert 被拒 -> 0 ACK、0 可见消息、无 receiving 状态
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(upsertCalls).toBe(2), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws.ackedIds).toEqual([]);
    expect((ui.getStore().messages[String(bobCid)] ?? []).length).toBe(0);
    expect(ui.getStore().fileTransfers[sid]).toBeUndefined();

    // 第 2 次不解锁、不刷新代次立即重投完全相同的清单（queue_id=101）：
    // 必须检查持久层未验证入站传输记录并再次尝试恢复持久化，遭遇冲突后仍 0 ACK（绝不走早期 duplicate 分支误发 ACK 101！）
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(upsertCalls).toBe(3), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws.ackedIds).toEqual([]);
    expect(ui.getStore().fileTransfers[sid]).toBeUndefined();

    // 同时直接调 receivePaste 验证报告计数精确：addedCount=0, duplicates=0, errors.length=1
    const directRepeat = await act(async () => ui.getStore().receivePaste(msgManifest.text, bobCid));
    expect(directRepeat.addedCount).toBe(0);
    expect(directRepeat.duplicates).toBe(0);
    expect(directRepeat.errors.length).toBe(1);

    // 当瞬时写入故障解除后，再次重投清单即可就地恢复消息与接收态并 ACK 101，紧接着分片 102 校验完成并 ACK 102！
    rejectStaleEpoch = false;
    invokeInterceptor = null;
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(ws.ackedIds).toContain(101));
    expect((ui.getStore().messages[String(bobCid)] ?? []).length).toBe(1);

    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunk.msgId, blocks: msgChunk.blocks, queue_id: 102 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sid)).toBe(true));
    await waitFor(() => expect(ws.ackedIds).toContain(102));
    ui.unmount();
  });

  it("NEW5-P1-02: changePass 与 rotateKeys 提交写库后若最终 identity_gate_status 读取失败，必须同时锁定 Store 与 PGP 且不残留过时门禁态", async () => {
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "AliceGate", email: "gate@r5.test", passphrase: "InitPass#1", curve: "curve25519" });
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(pgp.isUnlocked()).toBe(true);
    expect(ui.getStore().gateHasPassphrase).toBe(true);

    // 1. changePass 移除口令：identity_update_guarded 与 settings_batch_set_guarded 均成功，仅最终 identity_gate_status 连续失败
    let failGateAfterBatch = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "settings_batch_set_guarded") {
        const res = await next(cmd, args);
        failGateAfterBatch = true;
        return res;
      }
      if (cmd === "identity_gate_status" && failGateAfterBatch) {
        throw new Error("模拟提交后最终门禁读取 I/O 失败");
      }
      return next(cmd, args);
    };

    let changeErr: unknown = null;
    await act(async () => {
      try {
        await ui.getStore().changePass("InitPass#1", "");
      } catch (e) {
        changeErr = e;
      }
    });
    invokeInterceptor = null;
    expect(String(changeErr)).toMatch(/最终门禁读取 I\/O 失败/);

    // Store 与 PGP 必须双双锁定，且门禁状态同步反映口令已移除（而非残留 true）
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(ui.getStore().gateHasPassphrase).toBe(false);
    expect(activeMock.db.identity?.hasPassphrase).toBe(false);

    // 随后可用空口令干净解锁并恢复完整会话
    await act(async () => {
      await ui.getStore().unlock("");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(pgp.isUnlocked()).toBe(true);

    // 2. rotateKeys 同类防线：identity_update_guarded 提交后最终 identity_gate_status 失败，同样必须强制锁定 Store 与 PGP
    let failGateAfterRotate = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "identity_update_guarded") {
        const res = await next(cmd, args);
        failGateAfterRotate = true;
        return res;
      }
      if (cmd === "identity_gate_status" && failGateAfterRotate) {
        throw new Error("模拟轮换后最终门禁读取失败");
      }
      return next(cmd, args);
    };

    let rotateErr: unknown = null;
    await act(async () => {
      try {
        await ui.getStore().rotateKeys();
      } catch (e) {
        rotateErr = e;
      }
    });
    invokeInterceptor = null;
    expect(String(rotateErr)).toMatch(/轮换后最终门禁读取失败/);

    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    ui.unmount();
  });

  it("NEW6-P0-01: 旧版合并行（单条 ooo_<key> 同时含文件 B1 与文件 A0）升级后，完成 A 绝不丢失 B1（含拆分成功与拆分失败双路径及跨重启）", async () => {
    for (const failUnlockSplit of [false, true]) {
      activeMock = createMockTauriDb();
      invokeInterceptor = null;
      localStorage.clear();
      sessionStorage.clear();
      pgp.lockIdentity();
      globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

      const bob = await makePeer("BobLegacyCombined");
      const ui1 = renderStore();
      await waitFor(() => expect(ui1.getStore().ready).toBe(true));
      await act(async () => {
        await ui1.getStore().createIdentity({ name: "Alice", email: "a@comb.test", passphrase: "CombPass#1", curve: "curve25519" });
      });
      const myId = ui1.getStore().identity!;
      const bobContact = await act(async () => ui1.getStore().addContactFromKey(bob.pub, "Bob"));
      const bobCid = bobContact.id;

      // 从当前身份的受保护 PQ 密钥环派生同一 localDek，模拟 3b059aa 旧写端落盘的单条合并 ooo_<oooKey> 行
      const kr = await unprotectKeyring(activeMock.db.identity!.pqKeys!, "CombPass#1");
      const dek = deriveLocalDek(kr);

      const sharedFileId = generateFileId();
      const bytesA = new Uint8Array(64).fill(0x61);
      const bytesB = new Uint8Array(FILE_CHUNK_SIZE + 64).fill(0x62);
      const shaA = toHex(sha256(bytesA));
      const shaB = toHex(sha256(bytesB));
      const keyA = generateFileKey();
      const keyB = generateFileKey();
      const sidA = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
      const sidB = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaB });
      const oooKey = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}` });

      const encA0 = encryptFileChunk({ fileKey: keyA, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });
      const encB0 = encryptFileChunk({
        fileKey: keyB,
        fileId: sharedFileId,
        idx: 0,
        totalChunks: 2,
        fileSha256: shaB,
        plaintext: bytesB.subarray(0, FILE_CHUNK_SIZE),
      });
      const encB1 = encryptFileChunk({
        fileKey: keyB,
        fileId: sharedFileId,
        idx: 1,
        totalChunks: 2,
        fileSha256: shaB,
        plaintext: bytesB.subarray(FILE_CHUNK_SIZE),
      });

      const chunkA0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 0, totalChunks: 1, ...encA0 };
      const chunkB0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 0, totalChunks: 2, ...encB0 };
      const chunkB1: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 1, totalChunks: 2, ...encB1 };

      // 注入旧版单条合并行 { oooKey, chunks: [B1, A0] }
      activeMock.db.fileTransfers.set(`ooo_${oooKey}`, {
        storageId: `ooo_${oooKey}`,
        fileId: sharedFileId,
        senderFpr: bob.fpr,
        direction: "in",
        contactId: bobCid,
        groupId: null,
        status: "pending-ooo",
        verified: false,
        payload: encryptLocalString(dek, JSON.stringify({ oooKey, chunks: [chunkB1, chunkA0] }), "file-transfer"),
        updatedAt: Date.now(),
      });

      // 模拟关机重启升级到当前版本
      act(() => ui1.getStore().lock());
      ui1.unmount();

      if (failUnlockSplit) {
        // 路径 2：解锁期拆分写失败 -> 验证 Layer 2 在 A 终验/排空时先独立重写 B1 再删旧合并行！
        invokeInterceptor = async (cmd, args, next) => {
          if (cmd === "file_transfer_upsert" && String((args?.transfer as { storageId?: string } | undefined)?.storageId ?? "").startsWith("ooo_")) {
            throw new Error("模拟解锁期拆分写入瞬时失败");
          }
          return next(cmd, args);
        };
      }

      const ui2 = renderStore();
      await waitFor(() => expect(ui2.getStore().ready).toBe(true));
      await act(async () => {
        await ui2.getStore().unlock("CombPass#1");
      });
      invokeInterceptor = null;

      if (!failUnlockSplit) {
        // 路径 1：解锁即已自动拆分为 2 条独立加密行，旧合并行已清除
        expect(activeMock.db.fileTransfers.has(`ooo_${oooKey}`)).toBe(false);
        expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(2);
      } else {
        // 路径 2：拆分失败时旧合并行原样保留
        expect(activeMock.db.fileTransfers.has(`ooo_${oooKey}`)).toBe(true);
      }

      const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
        kind: "pigeon-file-manifest",
        v: 1,
        fileId: sharedFileId,
        name: "legacy-a.bin",
        mime: "application/octet-stream",
        size: bytesA.byteLength,
        sha256: shaA,
        chunkSize: FILE_CHUNK_SIZE,
        totalChunks: 1,
        fileKeyB64: b64(keyA),
      });
      const msgManifestB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
        kind: "pigeon-file-manifest",
        v: 1,
        fileId: sharedFileId,
        name: "legacy-b.bin",
        mime: "application/octet-stream",
        size: bytesB.byteLength,
        sha256: shaB,
        chunkSize: FILE_CHUNK_SIZE,
        totalChunks: 2,
        fileKeyB64: b64(keyB),
      });
      const msgChunkB0 = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, chunkB0);

      // 投递 A 清单 -> A 消费 A0 并终验通过，但 B1 必须以独立行完好留存！
      await act(async () => {
        await ui2.getStore().receivePaste(msgManifestA.text, bobCid);
      });
      await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
      const survivingOoo = [...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"));
      expect(survivingOoo).toHaveLength(1);
      expect(survivingOoo[0]).not.toBe(`ooo_${oooKey}`);

      // 在 A 完成与 B 清单到达之间再经历一次完整锁屏重启！
      act(() => ui2.getStore().lock());
      ui2.unmount();

      const ui3 = renderStore();
      await waitFor(() => expect(ui3.getStore().ready).toBe(true));
      await act(async () => {
        await ui3.getStore().unlock("CombPass#1");
      });
      await act(async () => {
        await ui3.getStore().receivePaste(msgManifestB.text, bobCid);
        await ui3.getStore().receivePaste(msgChunkB0.text, bobCid);
      });
      await waitFor(() => expect(activeMock.db.attVerified.has(sidB)).toBe(true));
      expect(activeMock.db.attVerified.has(sidA)).toBe(true);
      expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
      expect(activeMock.db.fileTransfers.size).toBe(0);
      ui3.unmount();
    }
  });

  it("NEW6-P1-02: 清单恢复路径若 messages_list 读库失败，严禁写入 msgId=0 或误发 ACK 导致文件消息隐身", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobDescRead");
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "a@desc.test", passphrase: "DescPass#1", curve: "curve25519" });
    });
    const myId = ui.getStore().identity!;
    const bobContact = await act(async () => ui.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui.getStore().relayStatus).toBe("online"));
    const ws = FakeRelayWebSocket.latest!;

    const fileId = generateFileId();
    const bytes = new Uint8Array(64).fill(0x77);
    const sha = toHex(sha256(bytes));
    const fileKey = generateFileKey();
    const sid = deriveLocalStorageId(bob.fpr, fileId, { conversationKey: `c:${bobCid}`, manifestSha256: sha });
    const enc0 = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: bytes });
    const msgManifest = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "desc-read.bin",
      mime: "application/octet-stream",
      size: bytes.byteLength,
      sha256: sha,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(fileKey),
    });
    const msgChunk = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 1,
      ...enc0,
    });

    let upsertCalls = 0;
    let failMsgListOnce = false;
    let msgListFailures = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert") {
        upsertCalls += 1;
        if (upsertCalls === 2 || upsertCalls === 3) {
          throw new Error("工作区代次已变更，拒绝过时写入");
        }
      }
      if (cmd === "messages_list" && failMsgListOnce) {
        failMsgListOnce = false;
        msgListFailures += 1;
        throw new Error("模拟恢复读取 messages_list 瞬时故障");
      }
      return next(cmd, args);
    };

    // 第 1、2 次均被代次冲突拒绝（0 ACK）
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(upsertCalls).toBe(2), { timeout: 4000 });
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(upsertCalls).toBe(3), { timeout: 4000 });
    expect(ws.ackedIds).toEqual([]);

    // 第 3 次放行 upsert 但注入 messages_list 读失败：严禁 ACK 101，且不发布孤儿接收态！
    failMsgListOnce = true;
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(msgListFailures).toBe(1), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws.ackedIds).toEqual([]);
    expect((ui.getStore().messages[String(bobCid)] ?? []).length).toBe(0);
    expect(ui.getStore().fileTransfers[sid]).toBeUndefined();

    // 第 4 次读库正常：立刻恢复可见消息与接收态并 ACK 101，随后分片 102 完成校验并 ACK 102！
    invokeInterceptor = null;
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifest.msgId, blocks: msgManifest.blocks, queue_id: 101 });
    });
    await waitFor(() => expect(ws.ackedIds).toContain(101));
    expect((ui.getStore().messages[String(bobCid)] ?? []).length).toBe(1);

    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunk.msgId, blocks: msgChunk.blocks, queue_id: 102 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sid)).toBe(true));
    await waitFor(() => expect(ws.ackedIds).toContain(102));
    expect((ui.getStore().messages[String(bobCid)] ?? []).length).toBe(1);
    ui.unmount();
  });

  it("NEW6-P1-03 & NEW6-P2-01: 在线直投末片终验失败后重试必须重入终验而不误发 ACK；重启后晚到重复分片零 OOO 残留且不误伤同 fileId 其他文件", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobDirectRetry");
    const ui = renderStore();
    await waitFor(() => expect(ui.getStore().ready).toBe(true));
    await act(async () => {
      await ui.getStore().createIdentity({ name: "Alice", email: "a@direct.test", passphrase: "DirectPass#1", curve: "curve25519" });
    });
    const myId = ui.getStore().identity!;
    const bobContact = await act(async () => ui.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui.getStore().relayStatus).toBe("online"));
    const ws = FakeRelayWebSocket.latest!;

    const sharedFileId = generateFileId();
    const bytesA = new Uint8Array(64).fill(0x51);
    const bytesB = new Uint8Array(64).fill(0x52);
    const shaA = toHex(sha256(bytesA));
    const shaB = toHex(sha256(bytesB));
    const keyA = generateFileKey();
    const keyB = generateFileKey();
    const sidA = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
    const sidB = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaB });
    const encA0 = encryptFileChunk({ fileKey: keyA, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });
    const encB0 = encryptFileChunk({ fileKey: keyB, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaB, plaintext: bytesB });

    const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "direct-a.bin",
      mime: "application/octet-stream",
      size: bytesA.byteLength,
      sha256: shaA,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyA),
    });
    const msgChunkA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId,
      idx: 0,
      totalChunks: 1,
      ...encA0,
    });
    const msgChunkB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId: sharedFileId,
      idx: 0,
      totalChunks: 1,
      ...encB0,
    });
    const msgManifestB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "direct-b.bin",
      mime: "application/octet-stream",
      size: bytesB.byteLength,
      sha256: shaB,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyB),
    });

    // 1. 先投递清单 A（ACK 1）
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifestA.msgId, blocks: msgManifestA.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(ws.ackedIds).toEqual([1]));

    // 2. 在线直投末片 A0，连续两次注入 attachment_mark_verified 失败：
    //    首次和第二次重试都绝不可误发 ACK 2，状态维持 error 且持久化日志完整留存！
    let markAttempts = 0;
    let failMark = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA) {
        markAttempts += 1;
        if (failMark) throw new Error("模拟终验标记失败");
      }
      return next(cmd, args);
    };

    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(markAttempts).toBe(1), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws.ackedIds).toEqual([1]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);

    // 立即在线重投同一末片 A0（仍失败）：必须再次尝试终验而不是提前 return 并误发 ACK 2！
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(markAttempts).toBe(2), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 80));
    expect(ws.ackedIds).toEqual([1]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);

    // 解除标记故障后第 3 次在线重投末片 A0：立即完成终验、标记 ready 并 ACK 2！
    failMark = false;
    invokeInterceptor = null;
    await act(async () => {
      ws.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    await waitFor(() => expect(ws.ackedIds).toEqual([1, 2]));
    expect(ui.getStore().fileTransfers[sidA]?.status).toBe("ready");
    expect(activeMock.db.fileTransfers.size).toBe(0);

    // 3. NEW6-P2-01: 模拟传输层丢失 ACK，锁屏完整重启后再次投递相同的 A0：
    //    必须直接判重 ACK 且零 OOO 缓冲行残留，同时同 fileId 的文件 B 分片仍正常入缓冲并完成！
    act(() => ui.getStore().lock());
    ui.unmount();

    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().unlock("DirectPass#1");
    });
    await act(async () => {
      await ui2.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui2.getStore().relayStatus).toBe("online"));
    const ws2 = FakeRelayWebSocket.latest!;

    await act(async () => {
      ws2.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 20 });
    });
    await waitFor(() => expect(ws2.ackedIds).toContain(20));
    expect(activeMock.db.attVerified.has(sidA)).toBe(true);
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);

    // 模拟即便存在旧版/淘汰索引漏掉的 A0 OOO 缓冲行与 B0 并存，重复投递 A 清单也仅精准退休 A0 而完好保留 B0！
    activeMock.db.settings.delete("completed_chunk_keys_v1");
    act(() => ui2.getStore().lock());
    await act(async () => {
      await ui2.getStore().unlock("DirectPass#1");
    });
    await act(async () => {
      await ui2.getStore().receivePaste(msgChunkA.text, bobCid);
      await ui2.getStore().receivePaste(msgChunkB.text, bobCid);
    });
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(2);

    await act(async () => {
      await ui2.getStore().receivePaste(msgManifestA.text, bobCid);
    });
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(1);

    await act(async () => {
      await ui2.getStore().receivePaste(msgManifestB.text, bobCid);
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidB)).toBe(true));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
    ui2.unmount();
  });

  it("NEW7-P1-01: 启动自动终验挂起期间收到重复末片必须排队等待终验落地，绝不抢先 ACK 或阻断后续重试", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobStartupOverlap");
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    await act(async () => {
      await ui1.getStore().createIdentity({ name: "Alice", email: "a@ov.test", passphrase: "OvPass#1", curve: "curve25519" });
    });
    const myId = ui1.getStore().identity!;
    const bobContact = await act(async () => ui1.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui1.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const ws1 = FakeRelayWebSocket.latest!;

    const fileId = generateFileId();
    const bytesA = new Uint8Array(64).fill(0x5a);
    const shaA = toHex(sha256(bytesA));
    const keyA = generateFileKey();
    const sidA = deriveLocalStorageId(bob.fpr, fileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
    const encA0 = encryptFileChunk({ fileKey: keyA, fileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });

    const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "startup-overlap.bin",
      mime: "application/octet-stream",
      size: bytesA.byteLength,
      sha256: shaA,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyA),
    });
    const msgChunkA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 1,
      ...encA0,
    });

    // 1. 先投递清单 A（ACK 1），随后在线直投 A0 时令 attachment_mark_verified 失败一次（无 ACK 2）
    await act(async () => {
      ws1.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifestA.msgId, blocks: msgManifestA.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(ws1.ackedIds).toEqual([1]));

    let initialMarkFailed = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA && !initialMarkFailed) {
        initialMarkFailed = true;
        throw new Error("模拟首次终验标记失败");
      }
      return next(cmd, args);
    };
    await act(async () => {
      ws1.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(initialMarkFailed).toBe(true));
    await new Promise((r) => setTimeout(r, 80));
    expect(ws1.ackedIds).toEqual([1]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);

    // 2. 重启会话并在解锁自动终验处挂起第一次 attachment_mark_verified Promise，且令第二次也失败
    act(() => ui1.getStore().lock());
    ui1.unmount();

    let rejectPausedMark!: (err: Error) => void;
    let pausedMarkStarted = false;
    let startupMarkCount = 0;
    let sustainedMarkFailure = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA) {
        startupMarkCount += 1;
        if (startupMarkCount === 1) {
          pausedMarkStarted = true;
          await new Promise<void>((_, reject) => {
            rejectPausedMark = reject;
          });
        }
        if (sustainedMarkFailure) {
          throw new Error("模拟持续终验标记故障");
        }
      }
      return next(cmd, args);
    };

    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().unlock("OvPass#1");
    });
    await waitFor(() => expect(pausedMarkStarted).toBe(true));

    await act(async () => {
      await ui2.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui2.getStore().relayStatus).toBe("online"));
    const ws2 = FakeRelayWebSocket.latest!;

    // 3. 在启动终验仍未落盘时投递重复 A0（queue 2）：必须排队等待，绝不提前发 ACK 2！
    await act(async () => {
      ws2.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await new Promise((r) => setTimeout(r, 120));
    expect(ws2.ackedIds).toEqual([]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);

    // 4. 令挂起的启动终验拒绝（同时持续故障也拒绝排队重试的 mark #2）：仍 0 ACK、状态 error、日志完整保留！
    await act(async () => {
      rejectPausedMark(new Error("模拟启动终验标记拒绝"));
    });
    await waitFor(() => expect(startupMarkCount).toBe(2), { timeout: 4000 });
    await new Promise((r) => setTimeout(r, 100));
    expect(ws2.ackedIds).toEqual([]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);
    expect(ui2.getStore().fileTransfers[sidA]?.status).toBe("error");

    // 5. 清除故障后再次投递相同的 A0（queue 2）：绝不命中 processedControlIds 提前误 ACK，必须真正完成终验并 ACK [2]！
    sustainedMarkFailure = false;
    invokeInterceptor = null;
    await act(async () => {
      ws2.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    await waitFor(() => expect(ws2.ackedIds).toEqual([2]));
    expect(ui2.getStore().fileTransfers[sidA]?.status).toBe("ready");
    expect(activeMock.db.fileTransfers.size).toBe(0);
    ui2.unmount();
  });

  it("NEW7-P2-01: 拆分写故障贯穿解锁与 A 终验全程后，下次重启恢复仅保留未完成 B1 而不再还原已终验 A0", async () => {
    const bob = await makePeer("BobExtendedOutage");
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    await act(async () => {
      await ui1.getStore().createIdentity({ name: "Alice", email: "a@outage.test", passphrase: "OutPass#1", curve: "curve25519" });
    });
    const myId = ui1.getStore().identity!;
    const bobContact = await act(async () => ui1.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    const kr = await unprotectKeyring(activeMock.db.identity!.pqKeys!, "OutPass#1");
    const dek = deriveLocalDek(kr);

    const sharedFileId = generateFileId();
    const bytesA = new Uint8Array(64).fill(0x31);
    const bytesB = new Uint8Array(FILE_CHUNK_SIZE + 64).fill(0x32);
    const shaA = toHex(sha256(bytesA));
    const shaB = toHex(sha256(bytesB));
    const keyA = generateFileKey();
    const keyB = generateFileKey();
    const sidA = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
    const sidB = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaB });
    const oooKey = deriveLocalStorageId(bob.fpr, sharedFileId, { conversationKey: `c:${bobCid}` });

    const encA0 = encryptFileChunk({ fileKey: keyA, fileId: sharedFileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });
    const encB0 = encryptFileChunk({
      fileKey: keyB,
      fileId: sharedFileId,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaB,
      plaintext: bytesB.subarray(0, FILE_CHUNK_SIZE),
    });
    const encB1 = encryptFileChunk({
      fileKey: keyB,
      fileId: sharedFileId,
      idx: 1,
      totalChunks: 2,
      fileSha256: shaB,
      plaintext: bytesB.subarray(FILE_CHUNK_SIZE),
    });
    const chunkA0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 0, totalChunks: 1, ...encA0 };
    const chunkB0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 0, totalChunks: 2, ...encB0 };
    const chunkB1: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: sharedFileId, idx: 1, totalChunks: 2, ...encB1 };

    // 注入旧合并行 [B1, A0]
    activeMock.db.fileTransfers.set(`ooo_${oooKey}`, {
      storageId: `ooo_${oooKey}`,
      fileId: sharedFileId,
      senderFpr: bob.fpr,
      direction: "in",
      contactId: bobCid,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: encryptLocalString(dek, JSON.stringify({ oooKey, chunks: [chunkB1, chunkA0] }), "file-transfer"),
      updatedAt: Date.now(),
    });
    act(() => ui1.getStore().lock());
    ui1.unmount();

    // 故障贯穿整个解锁与 A 完成阶段：所有 ooo_* 拆分写入均失败，旧合并行被保护以防丢 B1
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "file_transfer_upsert" && String((args?.transfer as { storageId?: string } | undefined)?.storageId ?? "").startsWith("ooo_")) {
        throw new Error("模拟持续 ooo 拆分写故障");
      }
      return next(cmd, args);
    };

    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().unlock("OutPass#1");
    });

    const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "outage-a.bin",
      mime: "application/octet-stream",
      size: bytesA.byteLength,
      sha256: shaA,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyA),
    });
    const msgManifestB = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: sharedFileId,
      name: "outage-b.bin",
      mime: "application/octet-stream",
      size: bytesB.byteLength,
      sha256: shaB,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      fileKeyB64: b64(keyB),
    });
    const msgChunkB0 = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, chunkB0);

    await act(async () => {
      await ui2.getStore().receivePaste(msgManifestA.text, bobCid);
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    // 持续写故障下旧合并行受保护，且已完成索引已写入
    expect(activeMock.db.fileTransfers.has(`ooo_${oooKey}`)).toBe(true);
    expect(activeMock.db.settings.has("completed_chunk_keys_v1")).toBe(true);

    // 写能力恢复后重启解锁：必须利用已完成索引过滤掉 A0，仅拆出 B1 一条独立行，旧合并行清空！
    invokeInterceptor = null;
    act(() => ui2.getStore().lock());
    ui2.unmount();

    const ui3 = renderStore();
    await waitFor(() => expect(ui3.getStore().ready).toBe(true));
    await act(async () => {
      await ui3.getStore().unlock("OutPass#1");
    });
    const oooAfterRecovery = [...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"));
    expect(oooAfterRecovery).toHaveLength(1);
    expect(oooAfterRecovery[0]).not.toBe(`ooo_${oooKey}`);

    // 无需重放 A 清单，直接交付 B 清单与 B0 -> B 2/2 校验完成，0 条 OOO 残留！
    await act(async () => {
      await ui3.getStore().receivePaste(msgManifestB.text, bobCid);
      await ui3.getStore().receivePaste(msgChunkB0.text, bobCid);
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidB)).toBe(true));
    expect([...activeMock.db.fileTransfers.keys()].filter((k) => k.startsWith("ooo_"))).toHaveLength(0);
    expect(activeMock.db.fileTransfers.size).toBe(0);
    ui3.unmount();
  });

  it("NEW8-P1-01: 启动终验挂起期间锁屏/重解锁（预提交与提交后双暂停点 + 锁态释放），旧回调绝不改盘、不删新会话日志、不向新连接误发 ACK", async () => {
    globalThis.WebSocket = FakeRelayWebSocket as unknown as typeof WebSocket;

    const bob = await makePeer("BobLockEpoch");
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    await act(async () => {
      await ui1.getStore().createIdentity({ name: "Alice", email: "a@le.test", passphrase: "LePass#1", curve: "curve25519" });
    });
    const myId = ui1.getStore().identity!;
    const bobContact = await act(async () => ui1.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    await act(async () => {
      await ui1.getStore().connectRelay("ws://localhost:8787");
    });
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const ws1 = FakeRelayWebSocket.latest!;

    const fileId = generateFileId();
    const bytesA = new Uint8Array(64).fill(0x6b);
    const shaA = toHex(sha256(bytesA));
    const keyA = generateFileKey();
    const sidA = deriveLocalStorageId(bob.fpr, fileId, { conversationKey: `c:${bobCid}`, manifestSha256: shaA });
    const encA0 = encryptFileChunk({ fileKey: keyA, fileId, idx: 0, totalChunks: 1, fileSha256: shaA, plaintext: bytesA });

    const msgManifestA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "lock-epoch.bin",
      mime: "application/octet-stream",
      size: bytesA.byteLength,
      sha256: shaA,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      fileKeyB64: b64(keyA),
    });
    const msgChunkA = await sealControlForRelayDm(bob, myId.fingerprint, myId.publicKey, {
      kind: "pigeon-file-chunk",
      v: 1,
      fileId,
      idx: 0,
      totalChunks: 1,
      ...encA0,
    });

    // 0. 先投递清单 A（ACK 1）并在直投 A0 时令首次 attachment_mark_verified 失败，留下未校验文件与日志
    await act(async () => {
      ws1.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgManifestA.msgId, blocks: msgManifestA.blocks, queue_id: 1 });
    });
    await waitFor(() => expect(ws1.ackedIds).toEqual([1]));

    let initFail = true;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA && initFail) {
        initFail = false;
        throw new Error("模拟初始终验标记失败");
      }
      return next(cmd, args);
    };
    await act(async () => {
      ws1.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await waitFor(() => expect(ui1.getStore().fileTransfers[sidA]?.status).toBe("error"));
    expect(ws1.ackedIds).toEqual([1]);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);

    // ===== 场景 A：预提交暂停 + 锁屏态直接释放（必须保持 100% 写隔离：verified 仍 false、日志保留）=====
    let releasePreLocked!: () => void;
    let preLockedHit = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA && !preLockedHit) {
        preLockedHit = true;
        await new Promise<void>((r) => {
          releasePreLocked = r;
        });
        return next(cmd, args);
      }
      return next(cmd, args);
    };
    act(() => ui1.getStore().lock());
    await act(async () => {
      await ui1.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(preLockedHit).toBe(true));
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const wsS0 = FakeRelayWebSocket.latest!;
    act(() => {
      wsS0.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(wsS0.ackedIds).toEqual([]);

    // 锁屏后在锁态释放旧预提交 Promise -> 写令牌已吊销，必须拒绝落盘且保留日志
    act(() => ui1.getStore().lock());
    await act(async () => {
      releasePreLocked();
      await new Promise((r) => setTimeout(r, 40));
    });
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);
    expect(activeMock.db.settings.has("completed_chunk_keys_v1")).toBe(false);

    // ===== 场景 B：预提交暂停 + 锁屏后立即重解锁（新会话 mark 失败）+ 释放旧 Promise =====
    let releasePreReunlock!: () => void;
    let preCallIdx = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA) {
        preCallIdx += 1;
        if (preCallIdx === 1) {
          await new Promise<void>((r) => {
            releasePreReunlock = r;
          });
          return next(cmd, args);
        }
        if (preCallIdx === 2) {
          throw new Error("模拟新会话启动终验失败");
        }
      }
      return next(cmd, args);
    };
    await act(async () => {
      await ui1.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(preCallIdx).toBe(1));
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const wsPreOld = FakeRelayWebSocket.latest!;
    act(() => {
      wsPreOld.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(wsPreOld.ackedIds).toEqual([]);

    // 锁屏并立即重解锁进入新会话（新会话启动终验失败）
    act(() => ui1.getStore().lock());
    await act(async () => {
      await ui1.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(preCallIdx).toBe(2));
    await waitFor(() => expect(ui1.getStore().fileTransfers[sidA]?.status).toBe("error"));
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const wsPreNew = FakeRelayWebSocket.latest!;
    expect(wsPreNew).not.toBe(wsPreOld);
    expect(wsPreNew.ackedIds).toEqual([]);

    // 释放旧预提交 Promise -> 必须被新代次/写令牌阻断：verified 仍 false、日志保留、新 WebSocket 0 ACK
    await act(async () => {
      releasePreReunlock();
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);
    expect(wsPreNew.ackedIds).toEqual([]);
    expect(activeMock.db.settings.has("completed_chunk_keys_v1")).toBe(false);

    // ===== 场景 C：提交后暂停（旧 DB 写入在锁前已提交，仅 JS Promise 挂起）+ 锁屏重解锁（新会话重组装清零 verified 且新 mark 失败）+ 释放旧 Promise + 冷重启自愈 =====
    let releasePostCommit!: () => void;
    let postCallIdx = 0;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_mark_verified" && args?.fileId === sidA) {
        postCallIdx += 1;
        if (postCallIdx === 1) {
          const out = await next(cmd, args);
          await new Promise<void>((r) => {
            releasePostCommit = r;
          });
          return out;
        }
        if (postCallIdx === 2) {
          throw new Error("模拟提交后场景新会话终验失败");
        }
      }
      return next(cmd, args);
    };
    act(() => ui1.getStore().lock());
    await act(async () => {
      await ui1.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(postCallIdx).toBe(1));
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const wsPostOld = FakeRelayWebSocket.latest!;
    act(() => {
      wsPostOld.emit({ type: "message", from: bob.fpr, group_id: null, msg_id: msgChunkA.msgId, blocks: msgChunkA.blocks, queue_id: 2 });
    });
    await new Promise((r) => setTimeout(r, 40));
    expect(wsPostOld.ackedIds).toEqual([]);

    // 锁屏并重解锁：新会话 attachment_assemble 重置 verified=false 且新会话 mark 失败
    act(() => ui1.getStore().lock());
    await act(async () => {
      await ui1.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(postCallIdx).toBe(2));
    await waitFor(() => expect(ui1.getStore().fileTransfers[sidA]?.status).toBe("error"));
    await waitFor(() => expect(ui1.getStore().relayStatus).toBe("online"));
    const wsPostNew = FakeRelayWebSocket.latest!;
    expect(wsPostNew).not.toBe(wsPostOld);
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);

    // 释放旧提交后 Promise -> 必须立即可感知代次/归属失效，绝不删新日志、不写去重、不向 wsPostNew 发 ACK！
    await act(async () => {
      releasePostCommit();
      await new Promise((r) => setTimeout(r, 60));
    });
    expect(activeMock.db.attVerified.has(sidA)).toBe(false);
    expect(activeMock.db.fileTransfers.has(sidA)).toBe(true);
    expect(wsPostNew.ackedIds).toEqual([]);
    expect(activeMock.db.settings.has("completed_chunk_keys_v1")).toBe(false);

    // 模拟冷重启（故障已清除且无网络重投）-> 保留的日志驱动自动终验完成，verified=true、日志清零、索引落盘！
    invokeInterceptor = null;
    act(() => ui1.getStore().lock());
    ui1.unmount();

    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().unlock("LePass#1");
    });
    await waitFor(() => expect(activeMock.db.attVerified.has(sidA)).toBe(true));
    await waitFor(() => expect(activeMock.db.fileTransfers.size).toBe(0));
    expect(ui2.getStore().fileTransfers[sidA]?.status).toBe("ready");
    expect(activeMock.db.settings.has("completed_chunk_keys_v1")).toBe(true);
    ui2.unmount();
  });

  it("NEW9-P1-01: 离线单片/多片与流式外发在锁屏瞬间阻断滞后写片，下次授权解锁安全回收全部外发未校验残片且保留已校验重试副本与入站日志", async () => {
    const bob = await makePeer("BobOutLock");
    const ui1 = renderStore();
    await waitFor(() => expect(ui1.getStore().ready).toBe(true));
    await act(async () => {
      await ui1.getStore().createIdentity({ name: "Alice", email: "a@out.test", passphrase: "OutPass#9", curve: "curve25519" });
    });
    const myId = ui1.getStore().identity!;
    const bobContact = await act(async () => ui1.getStore().addContactFromKey(bob.pub, "Bob"));
    const bobCid = bobContact.id;

    // 预置 1 条已校验外发重试副本（P1-11 控制）与 1 条未完成入站传输日志+分片（入站保护控制）
    const verifiedOutSid = "11111111111111112222222222222222";
    activeMock.db.attFiles.set(verifiedOutSid, new Uint8Array([1, 2, 3, 4]));
    activeMock.db.attVerified.add(verifiedOutSid);
    const keepInSid = "33333333333333334444444444444444";
    activeMock.db.attChunks.set(`${keepInSid}:0`, new Uint8Array([9, 8, 7]));
    activeMock.db.fileTransfers.set(keepInSid, {
      storageId: keepInSid,
      fileId: "keepin1",
      senderFpr: bob.fpr,
      direction: "in",
      contactId: bobCid,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: "UNREADABLE_KEEP_CONTROL",
      updatedAt: Date.now(),
    });

    // 场景 1：393,280 B（3 片）离线外发，第 0/1 片正常落盘，第 2 片写前挂起 -> 锁屏 -> 释放第 2 片！
    const multiBytes = new Uint8Array(FILE_CHUNK_SIZE * 2 + 64).fill(0x42);
    let releaseChunk2!: () => void;
    let chunk2Paused = false;
    let lockedMsgStatusWrites = 0;
    let isLockedNow = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "message_set_status" && isLockedNow) {
        lockedMsgStatusWrites += 1;
      }
      if (cmd === "attachment_put_chunk" && Number(args?.index) === 2 && !chunk2Paused) {
        chunk2Paused = true;
        await new Promise<void>((r) => {
          releaseChunk2 = r;
        });
        return next(cmd, args);
      }
      return next(cmd, args);
    };

    const sendMultiPromise = ui1
      .getStore()
      .sendFile({ contact: bobContact }, { name: "multi-offline.bin", type: "application/octet-stream", data: multiBytes }, { autoDownloadOffline: false })
      .catch((e) => e);

    await waitFor(() => expect(chunk2Paused).toBe(true));
    // 锁前已写入前 2 片（idx 0 & 1）
    const stagedKeysBeforeLock = [...activeMock.db.attChunks.keys()].filter((k) => !k.startsWith(`${keepInSid}:`));
    expect(stagedKeysBeforeLock).toHaveLength(2);
    const multiSid = stagedKeysBeforeLock[0].split(":")[0];
    expect(activeMock.db.attChunks.has(`${multiSid}:2`)).toBe(false);

    // 触发锁屏并释放滞后的第 2 片写请求 -> 必须被活跃写会话令牌阻断，绝不落盘第 2 片，也不在锁态调用 message_set_status！
    isLockedNow = true;
    act(() => ui1.getStore().lock());
    await act(async () => {
      releaseChunk2();
      await sendMultiPromise;
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(activeMock.db.attChunks.has(`${multiSid}:2`)).toBe(false);
    expect(lockedMsgStatusWrites).toBe(0);

    // 场景 2：重解锁后测试冷重启回收（前 2 片外发残片必须彻底清空为 0 字节，同时保留已校验重试副本与入站分片！）
    invokeInterceptor = null;
    isLockedNow = false;
    ui1.unmount();

    const ui2 = renderStore();
    await waitFor(() => expect(ui2.getStore().ready).toBe(true));
    await act(async () => {
      await ui2.getStore().unlock("OutPass#9");
    });
    const remainingMultiChunks = [...activeMock.db.attChunks.keys()].filter((k) => k.startsWith(`${multiSid}:`));
    expect(remainingMultiChunks).toHaveLength(0);
    expect(activeMock.db.attFiles.has(multiSid)).toBe(false);
    // 中断的外发附件消息状态自动收敛为 failed
    const bobMsgs = ui2.getStore().messages[String(bobCid)] ?? [];
    expect(bobMsgs.some((m) => m.direction === "out" && m.status === "failed")).toBe(true);
    // 已校验外发重试副本与入站未完成分片均完好保留！
    expect(activeMock.db.attVerified.has(verifiedOutSid)).toBe(true);
    expect(activeMock.db.attFiles.has(verifiedOutSid)).toBe(true);
    expect(activeMock.db.attChunks.has(`${keepInSid}:0`)).toBe(true);
    expect(activeMock.db.fileTransfers.has(keepInSid)).toBe(true);

    // 场景 3：流式外发（streamReadChunk）64 B 在片 0 写前挂起 -> 锁屏 -> 释放 -> 0 片落盘、0 字节残留！
    const streamBytes = new Uint8Array(64).fill(0x33);
    const streamSha = toHex(sha256(streamBytes));
    let releaseStreamChunk0!: () => void;
    let streamChunk0Paused = false;
    invokeInterceptor = async (cmd, args, next) => {
      if (cmd === "attachment_put_chunk" && Number(args?.index) === 0 && !streamChunk0Paused) {
        streamChunk0Paused = true;
        await new Promise<void>((r) => {
          releaseStreamChunk0 = r;
        });
        return next(cmd, args);
      }
      return next(cmd, args);
    };
    const sendStreamPromise = ui2
      .getStore()
      .sendFile(
        { contact: bobContact },
        {
          name: "stream-offline.bin",
          type: "application/octet-stream",
          size: streamBytes.byteLength,
          sha256: streamSha,
          streamReadChunk: async () => streamBytes,
        },
        { autoDownloadOffline: false },
      )
      .catch((e) => e);
    await waitFor(() => expect(streamChunk0Paused).toBe(true));
    act(() => ui2.getStore().lock());
    await act(async () => {
      releaseStreamChunk0();
      await sendStreamPromise;
      await new Promise((r) => setTimeout(r, 30));
    });
    // 除受保护的入站控制片外，0 条外发残片落盘
    const orphanChunks = [...activeMock.db.attChunks.keys()].filter((k) => !k.startsWith(`${keepInSid}:`));
    expect(orphanChunks).toHaveLength(0);
    // 确认 myId 未受影响
    expect(myId.fingerprint).toBeTruthy();
    ui2.unmount();
  });
});
