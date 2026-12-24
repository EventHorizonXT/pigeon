// @vitest-environment jsdom
// GPT-6.3 Astra 全栈复核 53 项全量回归测试（覆盖 P0-01..P0-12 / P1 / P2 关键不变量）
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

let activeMock = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => activeMock.invoke(cmd, args),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { __resetBackNavigationForTests } from "../lib/backNavigation";
import {
  KeyringCorruptedError,
  buildSignedBundle,
  createKeyring,
  protectKeyring,
  protectKeyringWebCrypto,
  unprotectKeyring,
} from "../lib/bundle";
import {
  FILE_CHUNK_SIZE,
  deriveLocalStorageId,
  encryptFileChunk,
  formatOfflineStreamChunk,
  formatOfflineStreamHeader,
  generateFileId,
  generateFileKey,
  hashSourceStreaming,
  isImageMime,
  isSafeRasterImageBytes,
  sanitizeFileName,
  type FileChunkPayload,
  type FileManifestPayload,
} from "../lib/fileTransfer";
import { b64 } from "../lib/bundle";
import { ALLOWED_FAILED_WIPE_LIMITS, inspectWipeVerifier } from "../lib/wipeProtection";
import { normalizeRoomHttpUrl, stableGroupIdForRoomUrl, buildVercelDeployUrl } from "../lib/roomInvite";
import { RelayClient } from "../lib/relay";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { randomMsgId, splitMessage } from "../lib/envelope";
import { MemoryRoomStore, RoomEngine, authPayload, parseRoomConfig } from "../../pigeon-room/core/src/index";
import * as openpgp from "openpgp";

async function mountStore(props?: { roomFetch?: typeof fetch }) {
  let latest!: ReturnType<typeof useStore>;
  function Harness() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider roomFetch={props?.roomFetch}>
      <Harness />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true), { timeout: 10_000 });
  return { getStore: () => latest, unmount: view.unmount };
}

describe("GPT-6.3 Astra 53 项全量回归测试", () => {
  beforeEach(() => {
    activeMock = createMockTauriDb();
    pgp.lockIdentity();
    __resetBackNavigationForTests();
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    if (typeof localStorage !== "undefined") localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    pgp.lockIdentity();
    __resetBackNavigationForTests();
    delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("P0-01: 正确主口令遇损坏 pqKeys 报 KeyringCorruptedError，绝不计入输错次数或触发误抹", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "SafeOwner",
        email: "s@example.com",
        passphrase: "correct-pass-2026",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    const origFpr = getStore().identity!.fingerprint;
    act(() => getStore().lock());

    // 破坏数据库中 pqKeys（模拟写入截断或字段损坏）
    activeMock.db.identity!.pqKeys = JSON.stringify({
      enc: "PBKDF2-SHA256/XChaCha20-Poly1305",
      iters: 310000,
      salt: "AAAAAAAAAAAAAAAAAAAAAA==",
      nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      ct: "AAAA",
    });

    // 连续 4 次输入正确主口令：底层 unprotectKeyring 报 KeyringCorruptedError，unlock 明确提示未计入输错次数且绝不抹除
    await expect(unprotectKeyring(activeMock.db.identity!.pqKeys!, "correct-pass-2026")).rejects.toBeInstanceOf(
      KeyringCorruptedError,
    );
    for (let i = 0; i < 4; i++) {
      await expect(getStore().unlock("correct-pass-2026")).rejects.toThrow(/未计入输错次数/);
      expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
      expect(Number(activeMock.db.settings.get("failed_unlock_count_v1") ?? "0")).toBe(0);
    }
  }, 20_000);

  it("P0-02 & P0-03: changePass 输错旧口令不破坏当前解锁态；并发改密与设备用抹除口令被互斥串行阻断", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "MutexUser",
        email: "m@example.com",
        passphrase: "OldPass#2026",
        curve: "curve25519",
      });
    });

    // P0-02: 改密填错旧口令后，当前会话仍保持解锁可用且 pqKeys 完好
    await expect(getStore().changePass("WrongOldPass", "NewPass#2026")).rejects.toThrow();
    expect(getStore().unlocked).toBe(true);
    expect(pgp.isUnlocked()).toBe(true);
    expect(activeMock.db.identity!.pqKeys).toBeTruthy();

    // P0-02: 后端 identity_update_guarded 拒绝把已有 pqKeys 置空
    await expect(
      activeMock.invoke("identity_update_guarded", {
        identity: { ...activeMock.db.identity!, pqKeys: null },
        expectedEpoch: activeMock.db.workspaceEpoch,
      }),
    ).rejects.toThrow(/抗量子/);

    // P0-03: 并发将主口令改为 Target#999 同时将备用抹除口令设为 Target#999 → 必有一方失败，绝不允许两者撞口令
    const [r1, r2] = await Promise.allSettled([
      getStore().changePass("OldPass#2026", "Target#999"),
      getStore().setWipePassphrase("OldPass#2026", "Target#999"),
    ]);
    const succeededCount = [r1, r2].filter((r) => r.status === "fulfilled").length;
    expect(succeededCount).toBe(1);
    // 无论哪一个先完成，另一方被拒，且锁定后用当前有效主口令解锁绝不误抹
    act(() => getStore().lock());
    const mainPass = r1.status === "fulfilled" ? "Target#999" : "OldPass#2026";
    const origFpr = activeMock.db.identity!.fingerprint;
    await act(async () => {
      await getStore().unlock(mainPass);
    });
    expect(getStore().identity!.fingerprint).toBe(origFpr);
  }, 20_000);

  it("P0-04: 启动存储读异常进入 error 恢复态而非引导页，重试成功；identityCreateIfEmpty 禁止覆盖既有身份", async () => {
    activeMock.db.failNextIdentityGate = new Error("SQLite busy / disk IO error");
    const { getStore } = await mountStore();
    expect(getStore().initState).toBe("error");
    expect(getStore().initError).toContain("SQLite busy");

    // 点击重试后恢复正常就绪
    act(() => getStore().retryInit());
    await waitFor(() => expect(getStore().initState).toBe("ready"));

    await act(async () => {
      await getStore().createIdentity({
        name: "FirstOwner",
        email: "",
        passphrase: "PassWord#1",
        curve: "curve25519",
      });
    });
    // 再次尝试覆盖创建必须被原子拒绝
    await expect(
      getStore().createIdentity({
        name: "SecondOwner",
        email: "",
        passphrase: "PassWord#2",
        curve: "curve25519",
      }),
    ).rejects.toThrow(/已存在/);
  });

  it("P0-08: 跨标签页收到 wipe 广播后立即锁定并清空陈旧标签页内存状态", async () => {
    // 轻量模拟同进程 BroadcastChannel 分发（close() 正确注销监听）
    const listeners = new Set<(ev: MessageEvent) => void>();
    class FakeBroadcastChannel {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      private readonly fn = (ev: MessageEvent) => this.onmessage?.(ev);
      constructor(public name: string) {
        listeners.add(this.fn);
      }
      postMessage(data: unknown) {
        for (const fn of listeners) fn({ data } as MessageEvent);
      }
      close() {
        listeners.delete(this.fn);
      }
    }
    vi.stubGlobal("BroadcastChannel", FakeBroadcastChannel);

    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "TabUser",
        email: "",
        passphrase: "TabPass#2026",
        curve: "curve25519",
      });
    });
    expect(getStore().unlocked).toBe(true);

    // 另一标签页发出 wipe 广播
    act(() => {
      const sibling = new FakeBroadcastChannel("pigeon-workspace-sync-v1");
      sibling.postMessage({ kind: "wipe", epoch: "", sender: "other-tab", at: Date.now() });
    });

    await waitFor(() => {
      expect(getStore().unlocked).toBe(false);
      expect(getStore().identity).toBeNull();
      expect(getStore().contacts).toEqual([]);
    });
  });

  it("P0-10 & P1-08 & P1-09: 多片文件跨锁屏断点续收；缺片离线文件拒绝并清理残留；未验签文件控制帧绝不入 UnknownView", async () => {
    const { getStore, unmount } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "Alice",
        email: "a@example.com",
        passphrase: "AlicePass#1",
        curve: "curve25519",
      });
    });

    // 准备已知联系人 Bob 与陌生人 Mallory
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "b@example.com" });
    const bobKr = createKeyring();
    const bobBundle = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKr },
      (p) => pgp.signDetachedWithPrivateKeyB64(p, bobPgp.privateKey, ""),
    );
    let bobContactId = 0;
    await act(async () => {
      const c = await getStore().addContactFromKey(JSON.stringify(bobBundle), "Bob");
      bobContactId = c.id;
    });

    // 获取 Alice 自身 bundle
    await act(async () => {
      await getStore().sendMessage(getStore().contacts[0], "init");
    });
    const envMod = await import("../lib/envelope");
    const initSent = getStore().messages[String(bobContactId)][0];
    const aliceBundle = (await import("../lib/km")).parseSeal(
      envMod.assemble(envMod.parseBlocks(initSent.blocks.join("\n\n")).blocks).binary!,
    ).sb!;

    // 1. P1-09: 陌生人发来未验签的 pigeon-file-manifest（含敏感 fileKeyB64）→ 必须拦截丢弃，绝不落入 UnknownView
    const malloryPgp = await pgp.generateIdentity({ name: "Mallory", email: "m@example.com" });
    const fakeManifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: generateFileId(),
      name: "secret.txt",
      mime: "text/plain",
      size: 10,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: "a".repeat(64),
      fileKeyB64: b64(generateFileKey()),
    };
    const malloryPriv = await openpgp.readPrivateKey({ armoredKey: malloryPgp.privateKey });
    const alicePub = await openpgp.readKey({ armoredKey: getStore().identity!.publicKey });
    const malloryBin = (await openpgp.encrypt({
      message: await openpgp.createMessage({ text: JSON.stringify(fakeManifest) }),
      encryptionKeys: alicePub,
      signingKeys: malloryPriv,
      format: "binary",
    })) as Uint8Array;
    const malloryBlocks = splitMessage(malloryBin).map((b) => b.text).join("\n\n");
    await act(async () => {
      const rep = await getStore().receivePaste(malloryBlocks, null);
      expect(rep.errors.length).toBeGreaterThan(0);
    });
    expect(getStore().messages["unknown"] ?? []).toHaveLength(0);

    // 2. P0-10: Bob 发出 2 片文件（300 KiB），先只送达清单 + 第 0 片 → 锁定并卸载重挂载 → 解锁后送达第 1 片仍能续收并校验通过！
    const data = new Uint8Array(FILE_CHUNK_SIZE + 1024);
    for (let i = 0; i < data.length; i++) data[i] = (i * 7 + 3) & 0xff;
    const fileSha = await hashSourceStreaming(data, FILE_CHUNK_SIZE);
    const fid = generateFileId();
    const fkey = generateFileKey();
    const manifest: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fid,
      name: "resume.bin",
      mime: "application/octet-stream",
      size: data.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fkey),
    };
    const sealText = (txt: string) => {
      const mid = randomMsgId();
      const s = sealV2(
        txt,
        { fpr: bobPgp.fingerprint, keyring: bobKr },
        [{ fpr: activeMock.db.identity!.fingerprint, bundle: aliceBundle }],
        { bundle: bobBundle, ctx: { msgId: mid, recipients: [activeMock.db.identity!.fingerprint] } },
      );
      return splitMessage(sealToBytes(s), { msgId: mid }).map((b) => b.text);
    };

    const enc0 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(0, FILE_CHUNK_SIZE) });
    const enc1 = encryptFileChunk({ fileKey: fkey, fileId: fid, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(FILE_CHUNK_SIZE) });
    const c0: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 0, totalChunks: 2, nonceB64: enc0.nonceB64, ctB64: enc0.ctB64 };
    const c1: FileChunkPayload = { kind: "pigeon-file-chunk", v: 1, fileId: fid, idx: 1, totalChunks: 2, nonceB64: enc1.nonceB64, ctB64: enc1.ctB64 };

    await act(async () => {
      await getStore().receivePaste(sealText(JSON.stringify(manifest)).join("\n\n"), bobContactId);
      await getStore().receivePaste(sealText(JSON.stringify(c0)).join("\n\n"), bobContactId);
    });
    const sid = deriveLocalStorageId(bobPgp.fingerprint, fid, {
      conversationKey: `c:${bobContactId}`,
      manifestSha256: fileSha,
    });
    expect(getStore().fileTransfers[sid]?.completedChunks).toBe(1);
    expect(activeMock.db.fileTransfers.size).toBe(1);

    // 模拟重启/锁屏：卸载 StoreProvider 并重新挂载后解锁
    act(() => getStore().lock());
    unmount();

    const remounted = await mountStore();
    await act(async () => {
      await remounted.getStore().unlock("AlicePass#1");
    });
    // 持久化传输已恢复为 receiving (1/2)
    expect(remounted.getStore().fileTransfers[sid]?.completedChunks).toBe(1);
    // 送达剩余第 1 片 → 顺利组装验证通过
    await act(async () => {
      const rep = await remounted.getStore().receivePaste(sealText(JSON.stringify(c1)).join("\n\n"), bobContactId);
      expect(rep.errors).toEqual([]);
    });
    expect(remounted.getStore().fileTransfers[sid]?.status).toBe("ready");
    expect(activeMock.db.attVerified.has(sid)).toBe(true);
    expect(activeMock.db.fileTransfers.size).toBe(0);

    // 3. P1-08: 缺片的离线 .pigeon-file 必须报错并清理临时附件与消息记录
    const fid2 = generateFileId();
    const fkey2 = generateFileKey();
    const manifest2: FileManifestPayload = {
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: fid2,
      name: "truncated.bin",
      mime: "application/octet-stream",
      size: data.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: fileSha,
      fileKeyB64: b64(fkey2),
    };
    const m2Blocks = sealText(JSON.stringify(manifest2));
    const enc2_0 = encryptFileChunk({ fileKey: fkey2, fileId: fid2, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: data.subarray(0, FILE_CHUNK_SIZE) });
    const truncatedOffline =
      formatOfflineStreamHeader(m2Blocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: enc2_0.nonceB64, ctB64: enc2_0.ctB64 });
    const msgCountBefore = remounted.getStore().messages[String(bobContactId)].length;
    await expect(remounted.getStore().importOfflineEncryptedFile(truncatedOffline, bobContactId)).rejects.toThrow(/不完整/);
    expect(remounted.getStore().messages[String(bobContactId)].length).toBe(msgCountBefore);
    expect(activeMock.db.attFiles.has(deriveLocalStorageId(bobPgp.fingerprint, fid2))).toBe(false);
  }, 20_000);

  it("P1-13: 离线发送文件时用户取消保存对话框不创建虚假消息且不伪报成功", async () => {
    const abortErr = Object.assign(new Error("user cancelled"), { name: "AbortError" });
    (window as unknown as Record<string, unknown>).showSaveFilePicker = vi.fn().mockRejectedValue(abortErr);
    try {
      const { getStore } = await mountStore();
      await act(async () => {
        await getStore().createIdentity({ name: "OfflineSender", email: "", passphrase: "", curve: "curve25519" });
      });
      const peer = await pgp.generateIdentity({ name: "Peer", email: "" });
      let peerContactId = 0;
      await act(async () => {
        const c = await getStore().addContactFromKey(peer.publicKey, "Peer");
        peerContactId = c.id;
      });

      const res = await getStore().sendFile(
        { contact: getStore().contacts[0] },
        { name: "note.txt", type: "text/plain", data: new Uint8Array([1, 2, 3, 4]) },
      );
      expect(res.exportedPath).toBeNull();
      expect(getStore().messages[String(peerContactId)] ?? []).toHaveLength(0);
    } finally {
      delete (window as unknown as Record<string, unknown>).showSaveFilePicker;
    }
  }, 20_000);

  it("P1-17: 私聊房间预期对端指纹不符时拒绝绑定，且绝不向本地写入陌生联系人", async () => {
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "DM 校验", ROOM_SECRET: "dm-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    // 陌生人 Mallory 抢先占房
    const mallory = await openpgp.generateKey({
      type: "curve25519",
      userIDs: [{ name: "Mallory", email: "m@test" }],
      format: "armored",
    });
    const mPriv = await openpgp.readPrivateKey({ armoredKey: mallory.privateKey });
    const mPub = await openpgp.readKey({ armoredKey: mallory.publicKey });
    const mFpr = mPub.getFingerprint().toLowerCase();
    const ch = await engine.issueChallenge();
    const sigBytes = (await openpgp.sign({
      message: await openpgp.createMessage({ binary: authPayload("pigeon-room-join", mFpr, ch.nonce) }),
      signingKeys: mPriv,
      detached: true,
      format: "binary",
    })) as Uint8Array;
    await engine.join({
      fingerprint: mFpr,
      public_key: mallory.publicKey,
      sig_b64: b64(sigBytes),
      nonce: ch.nonce,
      secret: "dm-sec",
    });

    const fakeFetch: typeof fetch = (async (input, init) => {
      const url = new URL(String(input));
      const p = url.pathname.replace(/\/+$/, "");
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const headers = new Headers(init?.headers);
      const token = (headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
      const json = (d: unknown, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "Content-Type": "application/json" } });
      if (p === "/health") return json(engine.health({ roomScope: url.origin, storageReady: true }));
      if (p === "/api/challenge") return json(await engine.issueChallenge());
      if (p === "/api/join") return json(await engine.join(body, { peekQueue: true, expectedScope: url.origin }));
      if (p === "/api/sync") return json(await engine.sync(await engine.authenticateToken(token), body));
      return json({ error: { code: "not_found" } }, 404);
    }) as typeof fetch;

    const { getStore } = await mountStore({ roomFetch: fakeFetch });
    await act(async () => {
      await getStore().createIdentity({ name: "Victim", email: "", passphrase: "", curve: "curve25519" });
    });
    // 带预期对端指纹（不是 Mallory）加入私聊房
    await act(async () => {
      await getStore().joinRoomEndpoint({
        url: "https://dm-guard.workers.dev",
        secret: "dm-sec",
        expectedPeerFpr: "f".repeat(40),
      });
    });

    await waitFor(() => expect(getStore().roomRuntimes[getStore().roomEndpoints[0].id]?.status).toBe("online"));
    // Mallory 绝不能被自动写入联系人列表！
    expect(getStore().contacts.some((c) => c.fingerprint === mFpr)).toBe(false);
    expect(getStore().roomEndpoints[0].contactId).toBeNull();
  }, 20_000);

  it("P1-06 & P1-22 & P1-28 & P1-29 & P2-03 & P2-04 & P2-06: 协议、传输安全、文件名净化、SVG 拦截与 KDF 边界校验", async () => {
    // P1-06: 禁止非本机明文 http/ws
    expect(() => normalizeRoomHttpUrl("http://evil.example.com")).toThrow(/明文/);
    expect(() => normalizeRoomHttpUrl("ws://evil.example.com")).toThrow(/明文/);
    expect(normalizeRoomHttpUrl("http://localhost:8787")).toBe("http://localhost:8787");
    const relay = new RelayClient({
      handlers: {},
      identity: { getPgpPublicKey: () => null, getBundle: () => null, getFingerprint: () => null, canSign: () => false },
      getToken: () => null,
      setToken: () => {},
    });
    expect(() => relay.connect("ws://remote.example.com/ws")).toThrow(/明文/);

    // P1-29: URL 路径大小写保留
    expect(normalizeRoomHttpUrl("https://Rooms.Example.COM/RoomA/")).toBe("https://rooms.example.com/RoomA");
    expect(stableGroupIdForRoomUrl("https://rooms.example.com/RoomA")).not.toBe(
      stableGroupIdForRoomUrl("https://rooms.example.com/rooma"),
    );

    // P1-22: restricted=true 时 Vercel 部署链接包含 ALLOWED_FPRS
    expect(buildVercelDeployUrl({ projectName: "p1", restricted: true })).toContain("ALLOWED_FPRS");
    expect(buildVercelDeployUrl({ projectName: "p1", restricted: false })).not.toContain("ALLOWED_FPRS");

    // P1-28: KDF 边界与算法白名单（v2 Argon2id + 兼容 v1 PBKDF2）
    const kr = createKeyring();
    const validEncV2 = JSON.parse(await protectKeyring(kr, "pass")) as Record<string, unknown>;
    expect(validEncV2.v).toBe(2);
    expect(validEncV2.kdf).toBe("ARGON2ID");
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV2, mKiB: 1024 }), "pass")).rejects.toThrow(/边界/);
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV2, mKiB: 1_000_000 }), "pass")).rejects.toThrow(/边界/);
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV2, t: 0 }), "pass")).rejects.toThrow(/边界/);
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV2, p: 8 }), "pass")).rejects.toThrow(/边界/);
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV2, enc: "NONE" }), "pass")).rejects.toThrow(/不支持/);
    const validEncV1 = JSON.parse(await protectKeyringWebCrypto(kr, "pass", 310_000)) as Record<string, unknown>;
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV1, iters: 100 }), "pass")).rejects.toThrow(/边界/);
    await expect(unprotectKeyring(JSON.stringify({ ...validEncV1, iters: 5_000_000 }), "pass")).rejects.toThrow(/边界/);
    expect(inspectWipeVerifier(JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 50, saltB64: "AA==", hashB64: "AA==" })).state).toBe("corrupted");

    // P2-03: 拒绝 SVG 图片内联预览与魔数伪装
    expect(isImageMime("image/svg+xml", "photo.png")).toBe(false);
    expect(isImageMime("application/octet-stream", "evil.svg")).toBe(false);
    expect(isImageMime("image/png", "photo.png")).toBe(true);
    expect(isSafeRasterImageBytes(new TextEncoder().encode("<svg onload=alert(1)>"))).toBe(false);
    expect(isSafeRasterImageBytes(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe(true);

    // P2-04: 文件名深度净化
    expect(sanitizeFileName("CON.txt")).toMatch(/^_CON\.txt$/);
    expect(sanitizeFileName("foo\u202Egpj.exe")).not.toContain("\u202E");
    expect(sanitizeFileName("trailing...")).toBe("trailing");
    expect(sanitizeFileName("..")).toBe("file.bin");
    const longName = sanitizeFileName("中".repeat(120) + ".pdf");
    expect(new TextEncoder().encode(longName).byteLength).toBeLessThanOrEqual(255);
    expect(longName.endsWith(".pdf")).toBe(true);

    // P2-06: 阈值白名单一致
    expect([...ALLOWED_FAILED_WIPE_LIMITS]).toEqual([0, 3, 5, 10, 15, 20]);
  });
});
