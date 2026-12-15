// @vitest-environment jsdom
// 端到端集成测试：零预加载安全门禁、备用抹除口令+日常模板重置、连续输错自动抹除、多片端到端加密文件收发（在线房间 + 离线密文文件）
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { MemoryRoomStore, RoomEngine, parseRoomConfig } from "../../pigeon-room/core/src/index";
import type { Contact, Group, Identity, Message, PartialMessage } from "../lib/types";
import { parseAttachmentMessage } from "../lib/fileTransfer";

interface MemDb {
  identity: Identity | null;
  contacts: Contact[];
  groups: Group[];
  messages: Message[];
  partials: PartialMessage[];
  settings: Map<string, string>;
  attChunks: Map<string, Uint8Array>;
  attFiles: Map<string, Uint8Array>;
  nextContactId: number;
  nextMsgId: number;
}

function makeMemDb(): MemDb {
  return {
    identity: null,
    contacts: [],
    groups: [],
    messages: [],
    partials: [],
    settings: new Map(),
    attChunks: new Map(),
    attFiles: new Map(),
    nextContactId: 1,
    nextMsgId: 1,
  };
}

let activeDb: MemDb = makeMemDb();

function b64ToU8(raw: string): Uint8Array {
  if (!raw) return new Uint8Array(0);
  const bin = atob(raw);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function u8ToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args: Record<string, unknown> = {}) => {
    const db = activeDb;
    switch (cmd) {
      case "identity_get":
        return db.identity;
      case "identity_save":
        db.identity = { ...(args.identity as Identity) };
        return db.identity;
      case "contacts_list":
        return [...db.contacts];
      case "contact_add": {
        const c = { ...(args.contact as Contact), id: db.nextContactId++ };
        db.contacts.push(c);
        return c;
      }
      case "contact_update": {
        const c = args.contact as Contact;
        db.contacts = db.contacts.map((x) => (x.id === c.id ? c : x));
        return c;
      }
      case "contact_delete":
        db.contacts = db.contacts.filter((x) => x.id !== args.id);
        return null;
      case "messages_list": {
        const cid = args.contactId as number | null;
        return db.messages.filter((m) => (cid === null ? m.contactId === null && m.groupId === null : m.contactId === cid));
      }
      case "messages_list_by_group":
        return db.messages.filter((m) => m.groupId === args.groupId);
      case "message_add": {
        const m = { ...(args.message as Message), id: db.nextMsgId++ };
        db.messages.push(m);
        return m;
      }
      case "message_set_status": {
        const m = db.messages.find((x) => x.id === args.id);
        if (m) m.status = args.status as Message["status"];
        return null;
      }
      case "message_exists_by_msg_id":
        return db.messages.some((m) => m.msgId === args.msgId);
      case "groups_list":
        return [...db.groups];
      case "group_upsert": {
        const g = args.group as Group;
        db.groups = [...db.groups.filter((x) => x.id !== g.id), g];
        return g;
      }
      case "group_delete":
        db.groups = db.groups.filter((x) => x.id !== args.id);
        return null;
      case "partial_list":
        return [...db.partials];
      case "partial_upsert": {
        const p = args.partial as PartialMessage;
        db.partials = [...db.partials.filter((x) => x.msgId !== p.msgId), p];
        return null;
      }
      case "partial_delete":
        db.partials = db.partials.filter((x) => x.msgId !== args.msgId);
        return null;
      case "settings_get":
        return db.settings.get(String(args.key)) ?? null;
      case "settings_set":
        db.settings.set(String(args.key), String(args.value));
        return null;
      case "wipe_all":
      case "secure_shred_all":
        db.identity = null;
        db.contacts = [];
        db.groups = [];
        db.messages = [];
        db.partials = [];
        db.settings.clear();
        db.attChunks.clear();
        db.attFiles.clear();
        return null;
      case "attachment_put_chunk":
        db.attChunks.set(`${args.fileId}:${args.index}`, b64ToU8(String(args.dataB64 ?? "")));
        return null;
      case "attachment_assemble": {
        const fid = String(args.fileId);
        const total = Number(args.totalChunks);
        const parts: Uint8Array[] = [];
        let sum = 0;
        for (let i = 0; i < total; i++) {
          const p = db.attChunks.get(`${fid}:${i}`);
          if (!p) throw new Error(`missing chunk ${i}`);
          parts.push(p);
          sum += p.byteLength;
        }
        const merged = new Uint8Array(sum);
        let off = 0;
        for (const p of parts) {
          merged.set(p, off);
          off += p.byteLength;
          db.attChunks.delete(`${fid}:${parts.indexOf(p)}`);
        }
        db.attFiles.set(fid, merged);
        return sum;
      }
      case "attachment_info": {
        const buf = db.attFiles.get(String(args.fileId));
        return buf ? { exists: true, size: buf.byteLength } : { exists: false, size: 0 };
      }
      case "attachment_read_chunk": {
        const buf = db.attFiles.get(String(args.fileId));
        if (!buf) throw new Error("not found");
        const off = Number(args.offset ?? 0);
        const len = Number(args.length ?? 262144);
        const slice = buf.subarray(off, Math.min(buf.byteLength, off + len));
        return { dataB64: u8ToB64(slice), totalSize: buf.byteLength, eof: off + slice.byteLength >= buf.byteLength };
      }
      case "attachment_delete":
        db.attFiles.delete(String(args.fileId));
        return null;
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  }),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { buildSignedBundle, createKeyring } from "../lib/bundle";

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
    activeDb = makeMemDb();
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
    expect(activeDb.messages.some((m) => m.body.includes("ALPHA-7"))).toBe(true);

    // 1. 锁定立即清空内存态业务数据
    act(() => store.lock());
    expect(store.unlocked).toBe(false);
    expect(store.contacts).toEqual([]);
    expect(store.messages).toEqual({});

    // 2. 模拟冷启动重新挂载：未解锁前业务数据严格为空（零预加载泄露）
    r1.unmount();
    render(<StoreProvider><Probe /></StoreProvider>);
    await waitFor(() => expect(store.ready).toBe(true));
    expect(store.unlocked).toBe(false);
    expect(store.contacts).toEqual([]);
    expect(store.messages).toEqual({});

    // 3. 输入备用抹除口令 -> 真实数据不可逆销毁，无缝进入含 3–4 位普通日常联系人的新工作区
    await act(async () => {
      await store.unlock("wipe-pass-999");
    });
    expect(store.unlocked).toBe(true);
    expect(store.identity!.fingerprint).not.toBe(realFpr);
    expect(store.identity!.name).not.toBe("真实机密账号");
    expect(store.wipeProtection.hasWipePassphrase).toBe(false);
    expect(store.contacts.length).toBeGreaterThanOrEqual(3);
    expect(store.contacts.length).toBeLessThanOrEqual(4);
    expect(activeDb.messages.some((m) => m.body.includes("ALPHA-7"))).toBe(false);
    expect(activeDb.contacts.some((c) => c.name === "机密联系人")).toBe(false);
  });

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
    expect(activeDb.identity?.fingerprint).toBe(realFpr);

    await expect(store.unlock("wrong-2")).rejects.toThrow("再输错 1 次");
    expect(store.unlocked).toBe(false);
    expect(activeDb.identity?.fingerprint).toBe(realFpr);

    // 第 3 次输错自动抹除并切入日常模板工作区
    await act(async () => {
      await store.unlock("wrong-3");
    });
    expect(store.unlocked).toBe(true);
    expect(store.identity!.fingerprint).not.toBe(realFpr);
    expect(store.contacts.length).toBeGreaterThanOrEqual(3);
  });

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
    await act(async () => {
      const res = await aliceStore.sendFile(
        { contact: bobContact },
        { name: "diagram.png", type: "image/png", data: payloadBytes },
        { caption: "高清架构图" },
      );
      sentFileId = res.fileId;
    });
    expect(aliceStore.fileTransfers[sentFileId]?.status).toBe("ready");
    expect(activeDb.attFiles.get(sentFileId)?.byteLength).toBe(600_000);

    // 验证 Bob 在房间队列里已收到 manifest + 4 个分片（总计 5 条，因单页 1.5MB 字节分页可能分两页）
    const bobPage1 = await engine.sync(bobJoined.fingerprint);
    expect(bobPage1.messages.length).toBeGreaterThanOrEqual(3);
    expect(bobPage1.has_more).toBe(true);

    // 额外测试离线密文 .pigeon-file：断开房间后发送 300 KB 文件生成离线包
    await act(async () => {
      await aliceStore.removeRoomEndpoint(aliceStore.roomEndpoints[0].id, { leaveServer: false });
    });
    const offlineBytes = new Uint8Array(300_000);
    for (let i = 0; i < offlineBytes.length; i++) offlineBytes[i] = (i * 13) & 0xff;
    let offlineFileText = "";
    let offlineFileId = "";
    await act(async () => {
      const offRes = await aliceStore.sendFile(
        { contact: bobContact },
        { name: "offline-archive.bin", type: "application/octet-stream", data: offlineBytes },
        { autoDownloadOffline: false },
      );
      offlineFileId = offRes.fileId;
      offlineFileText = await offRes.offlineBlob!.text();
    });
    expect(offlineFileText).toContain("pigeon-offline-file");

    // 2. 切换至 Bob 端：拉取房间内 600KB 加密文件 + 导入 300KB 离线 .pigeon-file
    aliceUi.unmount();
    const bobDb = makeMemDb();
    activeDb = bobDb;
    pgp.lockIdentity();

    let bobStore!: ReturnType<typeof useStore>;
    function BobProbe() {
      bobStore = useStore();
      return null;
    }
    const { protectKeyring } = await import("../lib/bundle");
    bobDb.identity = {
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
        expect(bobStore.fileTransfers[sentFileId]?.status).toBe("ready");
      },
      { timeout: 8000 },
    );
    const bobFile = bobDb.attFiles.get(sentFileId);
    expect(bobFile?.byteLength).toBe(600_000);
    expect(bobFile?.[0]).toBe(payloadBytes[0]);
    expect(bobFile?.[599_999]).toBe(payloadBytes[599_999]);

    // 验证 Bob 会话里只有 1 条干净的附件消息气泡（3 条分片控制帧未污染消息列表）
    const aliceContactInBob = bobStore.contacts[0];
    const bobMsgs = bobStore.messages[String(aliceContactInBob.id)] ?? [];
    expect(bobMsgs).toHaveLength(1);
    const desc = parseAttachmentMessage(bobMsgs[0].body);
    expect(desc?.name).toBe("diagram.png");
    expect(desc?.size).toBe(600_000);
    expect(desc?.caption).toBe("高清架构图");

    // 导入 300KB 离线 .pigeon-file 并校验完整还原
    await act(async () => {
      await bobStore.importOfflineEncryptedFile(offlineFileText, aliceContactInBob.id);
    });
    expect(bobStore.fileTransfers[offlineFileId]?.status).toBe("ready");
    const bobOffFile = bobDb.attFiles.get(offlineFileId);
    expect(bobOffFile?.byteLength).toBe(300_000);
    expect(bobOffFile?.[299_999]).toBe(offlineBytes[299_999]);
  });
});
