// @vitest-environment jsdom
// 端到端集成测试：零预加载安全门禁、备用抹除口令+日常模板重置、连续输错自动抹除、多片端到端加密文件收发（在线房间 + 离线密文文件）
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { MemoryRoomStore, RoomEngine, parseRoomConfig } from "../../pigeon-room/core/src/index";
import { deriveLocalStorageId, parseAttachmentMessage } from "../lib/fileTransfer";
import { LOCAL_ENC_PREFIX, deriveLocalDek, streamDecryptLocalAttachment } from "../lib/localCrypto";
import { createMockTauriDb } from "./mockTauriDb";

let activeMock = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args: Record<string, unknown> = {}) => activeMock.invoke(cmd, args)),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { buildSignedBundle, createKeyring, unb64 } from "../lib/bundle";

async function readDecryptedMockAttachment(
  dbObj: ReturnType<typeof createMockTauriDb>["db"],
  storageId: string,
  dek: Uint8Array | null,
): Promise<Uint8Array> {
  const raw = dbObj.attFiles.get(storageId);
  if (!raw) throw new Error(`missing attachment ${storageId}`);
  const parts: Uint8Array[] = [];
  let total = 0;
  await streamDecryptLocalAttachment(
    storageId,
    dek,
    async (offset, length) => {
      const slice = raw.subarray(offset, Math.min(raw.byteLength, offset + length));
      return { bytes: slice, totalSize: raw.byteLength, eof: offset + slice.byteLength >= raw.byteLength };
    },
    (plain) => {
      parts.push(new Uint8Array(plain));
      total += plain.byteLength;
    },
  );
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

function createEngineFetch(engine: RoomEngine): typeof fetch {
  const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
  return (async (input, init) => {
    const url = new URL(String(input));
    const path = url.pathname.replace(/\/+$/, "");
    const headers = new Headers(init?.headers);
    const auth = headers.get("Authorization") ?? "";
    const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const scope = url.origin.toLowerCase();
    try {
      if (path === "/health" || path === "/api/health") {
        return json(engine.health({ roomScope: scope, storageReady: true }));
      }
      if (path === "/api/challenge") {
        return json(await engine.issueChallenge());
      }
      if (path === "/api/join") {
        return json(await engine.join(body, { peekQueue: true, expectedScope: scope }));
      }
      if (path === "/api/auth") {
        return json(await engine.auth(body, { peekQueue: true, expectedScope: scope }));
      }
      if (path === "/api/send") {
        const fpr = await engine.authenticateToken(token);
        return json(await engine.send(fpr, body));
      }
      if (path === "/api/sync") {
        const fpr = await engine.authenticateToken(token);
        return json(await engine.sync(fpr, { bundle: body.bundle }));
      }
      if (path === "/api/ack") {
        const fpr = await engine.authenticateToken(token);
        return json(await engine.ack(fpr, body.queue_ids ?? []));
      }
      return json({ error: { code: "not_found", message: "not_found" } }, 404);
    } catch (e) {
      const err = e as { code?: string; message?: string; httpStatus?: number };
      return json({ error: { code: err.code ?? "err", message: err.message ?? "err" } }, err.httpStatus ?? 400);
    }
  }) as typeof fetch;
}

describe("安全门禁、抹除保护与无限大小加密文件集成", () => {
  afterEach(() => {
    cleanup();
    pgp.lockIdentity();
    activeMock = createMockTauriDb();
  });

  it("启动门禁零预加载，输入备用抹除口令后销毁真实私钥与历史并无缝进入拟真日常模板工作区", async () => {
    let store!: ReturnType<typeof useStore>;
    function Probe() {
      store = useStore();
      return null;
    }

    const r1 = render(<StoreProvider><Probe /></StoreProvider>);
    await waitFor(() => expect(store.ready).toBe(true));

    await act(async () => {
      await store.createIdentity({
        name: "真实机密账号",
        email: "real@example.com",
        passphrase: "real-pass-2026",
        curve: "curve25519",
        wipePassphrase: "wipe-pass-999",
      });
    });
    const realFpr = store.identity!.fingerprint;
    expect(store.wipeProtection.hasWipePassphrase).toBe(true);

    // 写入一条敏感联系人与消息
    const peer = await pgp.generateIdentity({ name: "机密联系人", email: "" });
    await act(async () => {
      const c = await store.addContactFromKey(peer.publicKey, "机密联系人");
      await store.sendMessage(c, "绝密行动代号 ALPHA-7");
    });
    expect(store.contacts).toHaveLength(1);
    // P1-05: 数据库静态落盘正文已加密，绝不留存明文 "ALPHA-7"，而内存态可正常展示明文
    expect(activeMock.db.messages[0]?.body.startsWith(LOCAL_ENC_PREFIX)).toBe(true);
    expect(activeMock.db.messages.some((m) => m.body.includes("ALPHA-7"))).toBe(false);
    expect(store.messages[String(store.contacts[0].id)]?.[0]?.body).toBe("绝密行动代号 ALPHA-7");

    // 1. 锁定立即清空内存态业务数据与身份 PII（P1-01）
    act(() => store.lock());
    expect(store.unlocked).toBe(false);
    expect(store.identity).toBeNull();
    expect(store.hasIdentity).toBe(true);
    expect(store.contacts).toEqual([]);
    expect(store.messages).toEqual({});

    // 2. 模拟冷启动重新挂载：未解锁前身份 PII 与业务数据严格为空（零预加载泄露）
    r1.unmount();
    render(<StoreProvider><Probe /></StoreProvider>);
    await waitFor(() => expect(store.ready).toBe(true));
    expect(store.unlocked).toBe(false);
    expect(store.hasIdentity).toBe(true);
    expect(store.identity).toBeNull();
    expect(store.contacts).toEqual([]);
    expect(store.messages).toEqual({});

    // 3. 输入备用抹除口令 -> 真实数据不可逆销毁，无缝进入含 3–4 位普通日常联系人（真实 Curve25519 公钥且未核验）的新工作区
    await act(async () => {
      await store.unlock("wipe-pass-999");
    });
    expect(store.unlocked).toBe(true);
    expect(store.identity!.fingerprint).not.toBe(realFpr);
    expect(store.identity!.name).not.toBe("真实机密账号");
    expect(store.wipeProtection.hasWipePassphrase).toBe(false);
    expect(store.contacts.length).toBeGreaterThanOrEqual(3);
    expect(store.contacts.length).toBeLessThanOrEqual(4);
    expect(store.contacts.every((c) => c.verified === false && (c.publicKey ?? "").includes("BEGIN PGP PUBLIC KEY BLOCK"))).toBe(true);
    expect(activeMock.db.messages.some((m) => m.body.includes("ALPHA-7"))).toBe(false);
    expect(activeMock.db.contacts.some((c) => c.name === "机密联系人")).toBe(false);
  }, 30000);

  it("开启连续输错自动抹除（阈值 3 次）后，第 3 次输错立即销毁数据并重置为日常模板", async () => {
    let store!: ReturnType<typeof useStore>;
    function Probe() {
      store = useStore();
      return null;
    }

    render(<StoreProvider><Probe /></StoreProvider>);
    await waitFor(() => expect(store.ready).toBe(true));

    await act(async () => {
      await store.createIdentity({
        name: "高敏账号",
        email: "",
        passphrase: "main-password-1",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    const realFpr = store.identity!.fingerprint;
    act(() => store.lock());

    await expect(store.unlock("wrong-1")).rejects.toThrow("再输错 2 次");
    expect(store.unlocked).toBe(false);
    expect(activeMock.db.identity?.fingerprint).toBe(realFpr);

    await expect(store.unlock("wrong-2")).rejects.toThrow("再输错 1 次");
    expect(store.unlocked).toBe(false);
    expect(activeMock.db.identity?.fingerprint).toBe(realFpr);

    // 第 3 次输错自动抹除并切入日常模板工作区
    await act(async () => {
      await store.unlock("wrong-3");
    });
    expect(store.unlocked).toBe(true);
    expect(store.identity!.fingerprint).not.toBe(realFpr);
    expect(store.contacts.length).toBeGreaterThanOrEqual(3);
  }, 30000);

  it("经真实 RoomEngine 端到端发送 600KB 多片加密文件并完整校验落盘，同时验证离线 .pigeon-file 导入解密", async () => {
    // 准备一个内存 RoomEngine（HTTP 模式，模拟 Vercel/CF HTTP）
    const engine = new RoomEngine({
      config: parseRoomConfig({ ROOM_MODE: "dm", ROOM_NAME: "文件测试房", ROOM_SECRET: "file-sec" }),
      store: new MemoryRoomStore(),
      transports: ["http"],
    });
    const roomFetch = createEngineFetch(engine);

    // 准备对端 Bob 身份并先加入房间
    const bobId = await pgp.generateIdentity({ name: "Bob", email: "bob@example.com" });
    const bobKr = createKeyring();
    const bobBundle = await buildSignedBundle(
      { pgpFpr: bobId.fingerprint, pgpPublic: bobId.publicKey, keyring: bobKr },
      (b) => pgp.signDetachedWithPrivateKeyB64(b, bobId.privateKey),
    );
    const chBob = await engine.issueChallenge();
    const { authPayloadV2, sha256Hex } = await import("../../pigeon-room/core/src/index");
    const bobBundleStr = JSON.stringify(bobBundle);
    const bobSig = await pgp.signDetachedWithPrivateKeyB64(
      authPayloadV2({
        kind: "pigeon-room-join",
        scope: "https://files.workers.dev",
        fpr: bobId.fingerprint,
        nonce: chBob.nonce,
        bundleHash: await sha256Hex(bobBundleStr),
      }),
      bobId.privateKey,
    );
    const bobJoined = await engine.join(
      {
        fingerprint: bobId.fingerprint,
        public_key: bobId.publicKey,
        bundle: bobBundleStr,
        sig_b64: bobSig,
        nonce: chBob.nonce,
        secret: "file-sec",
        auth_v: 2,
        room_scope: "https://files.workers.dev",
      },
      { expectedScope: "https://files.workers.dev" },
    );

    // 1. Alice 端初始化并加入房间，发送 600 KB（3 分片）二进制文件
    let aliceStore!: ReturnType<typeof useStore>;
    function AliceProbe() {
      aliceStore = useStore();
      return null;
    }
    const aliceUi = render(<StoreProvider roomFetch={roomFetch}><AliceProbe /></StoreProvider>);
    await waitFor(() => expect(aliceStore.ready).toBe(true));

    await act(async () => {
      await aliceStore.createIdentity({ name: "Alice", email: "alice@example.com", passphrase: "", curve: "curve25519" });
    });
    await act(async () => {
      await aliceStore.joinRoomEndpoint({ url: "https://files.workers.dev", secret: "file-sec" });
    });
    await waitFor(() => expect(aliceStore.contacts.length).toBe(1));
    const bobContact = aliceStore.contacts[0];

    const payloadBytes = new Uint8Array(600_000);
    for (let i = 0; i < payloadBytes.length; i++) payloadBytes[i] = (i * 19 + (i >> 7)) & 0xff;

    let sentFileId = "";
    let sentStorageId = "";
    await act(async () => {
      const res = await aliceStore.sendFile(
        { contact: bobContact },
        { name: "diagram.png", type: "image/png", data: payloadBytes },
        { caption: "高清架构图" },
      );
      sentFileId = res.fileId;
      sentStorageId = res.storageId ?? deriveLocalStorageId(aliceStore.identity!.fingerprint, sentFileId);
    });
    expect(aliceStore.fileTransfers[sentStorageId]?.status).toBe("ready");
    // P1-05 & P1-10: 本地附件按发送者+会话+摘要隔离命名空间静态加密存储（PGA2）并标记 verified
    expect(activeMock.db.attVerified.has(sentStorageId)).toBe(true);
    const aliceRawStored = activeMock.db.attFiles.get(sentStorageId);
    expect(aliceRawStored).toBeDefined();
    expect(String.fromCharCode(...aliceRawStored!.subarray(0, 4))).toBe("PGA2");

    // 验证 Bob 在房间队列里已收到 manifest + 4 个分片（总计 5 条，因单页 1.5MB 字节分页可能分两页）
    const bobPage1 = await engine.sync(bobJoined.fingerprint);
    expect(bobPage1.messages.length).toBeGreaterThanOrEqual(3);
    expect(bobPage1.has_more).toBe(true);

    // 额外测试离线密文 .pigeon-file：断开房间后发送 300 KB 文件生成新版流式 NDJSON 离线包
    await act(async () => {
      await aliceStore.removeRoomEndpoint(aliceStore.roomEndpoints[0].id, { leaveServer: false });
    });
    const offlineBytes = new Uint8Array(300_000);
    for (let i = 0; i < offlineBytes.length; i++) offlineBytes[i] = (i * 13) & 0xff;
    let offlineFileText = "";
    let offlineFileId = "";
    const aliceFpr = aliceStore.identity!.fingerprint;
    await act(async () => {
      const offRes = await aliceStore.sendFile(
        { contact: bobContact },
        { name: "offline-archive.bin", type: "application/octet-stream", data: offlineBytes },
        { autoDownloadOffline: false },
      );
      offlineFileId = offRes.fileId;
      offlineFileText = await offRes.offlineBlob!.text();
    });
    expect(offlineFileText).toContain("pigeon-offline-stream");

    // 2. 切换至 Bob 端：拉取房间内 600KB 加密文件 + 导入 300KB 离线 .pigeon-file
    aliceUi.unmount();
    const bobMock = createMockTauriDb();
    activeMock = bobMock;
    pgp.lockIdentity();

    let bobStore!: ReturnType<typeof useStore>;
    function BobProbe() {
      bobStore = useStore();
      return null;
    }
    const { protectKeyring } = await import("../lib/bundle");
    bobMock.db.identity = {
      name: "Bob",
      email: "bob@example.com",
      publicKey: bobId.publicKey,
      privateKey: bobId.privateKey,
      fingerprint: bobId.fingerprint,
      curve: "curve25519",
      hasPassphrase: false,
      pqKeys: await protectKeyring(bobKr, ""),
      createdAt: Date.now(),
    };
    render(<StoreProvider roomFetch={roomFetch}><BobProbe /></StoreProvider>);
    await waitFor(() => expect(bobStore.ready && bobStore.unlocked).toBe(true));
    await act(async () => {
      await bobStore.joinRoomEndpoint({ url: "https://files.workers.dev", secret: "file-sec" });
    });

    await waitFor(
      () => {
        const entry = Object.values(bobStore.fileTransfers).find((t) => t.fileId === sentFileId);
        expect(entry?.status).toBe("ready");
      },
      { timeout: 8000 },
    );
    const bobDek = deriveLocalDek(bobKr);
    const aliceContactInBob = bobStore.contacts[0];
    const bobMsgs = bobStore.messages[String(aliceContactInBob.id)] ?? [];
    expect(bobMsgs).toHaveLength(1);
    const desc = parseAttachmentMessage(bobMsgs[0].body);
    expect(desc?.name).toBe("diagram.png");
    expect(desc?.size).toBe(600_000);
    expect(desc?.caption).toBe("高清架构图");

    const bobStorageId = desc?.storageId ?? deriveLocalStorageId(aliceFpr, sentFileId);
    expect(bobMock.db.attVerified.has(bobStorageId)).toBe(true);
    const bobFile = await readDecryptedMockAttachment(bobMock.db, bobStorageId, bobDek);
    expect(bobFile.byteLength).toBe(600_000);
    expect(bobFile[0]).toBe(payloadBytes[0]);
    expect(bobFile[599_999]).toBe(payloadBytes[599_999]);

    // 导入 300KB 离线 .pigeon-file 并校验完整还原
    await act(async () => {
      await bobStore.importOfflineEncryptedFile(offlineFileText, aliceContactInBob.id);
    });
    const bobOffTransfer = Object.values(bobStore.fileTransfers).find((t) => t.fileId === offlineFileId);
    expect(bobOffTransfer?.status).toBe("ready");
    const bobOffMsg = (bobStore.messages[String(aliceContactInBob.id)] ?? []).find((m) => {
      const d = parseAttachmentMessage(m.body);
      return d?.fileId === offlineFileId;
    });
    const bobOffStorageId = parseAttachmentMessage(bobOffMsg?.body ?? "")?.storageId ?? deriveLocalStorageId(aliceFpr, offlineFileId);
    const bobOffFile = await readDecryptedMockAttachment(bobMock.db, bobOffStorageId, bobDek);
    expect(bobOffFile.byteLength).toBe(300_000);
    expect(bobOffFile[299_999]).toBe(offlineBytes[299_999]);
  }, 60000);
});
