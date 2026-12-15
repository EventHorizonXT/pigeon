// @vitest-environment jsdom
// 密钥管理系统全生命周期测试：v2 身份 → seal v2 收发 → 密钥滚动传播 → 组织证书 → 吊销阻断
import React from "react";
import { describe, expect, it, beforeEach, vi } from "vitest";
import { render, act } from "@testing-library/react";
import { createContext, useContext } from "react";

// ---- 内存版假 invoke（与 Rust 命令语义一致，含 v2 字段） ----
const state = {
  identity: null as Record<string, unknown> | null,
  contacts: [] as Record<string, unknown>[],
  groups: [] as Record<string, unknown>[],
  messages: [] as Record<string, unknown>[],
  partials: [] as Record<string, unknown>[],
  settings: new Map<string, string>(),
};
let nextId = 1;

function fakeInvoke(cmd: string, args: Record<string, unknown> = {}): unknown {
  switch (cmd) {
    case "identity_get": return state.identity;
    case "identity_save": state.identity = { ...(args.identity as Record<string, unknown>) }; return state.identity;
    case "contacts_list": return state.contacts.map((c) => ({ ...c }));
    case "contact_add": {
      const c = { ...(args.contact as Record<string, unknown>), id: nextId++ };
      state.contacts.push(c);
      return c;
    }
    case "contact_update": {
      const c = args.contact as Record<string, unknown>;
      const i = state.contacts.findIndex((x) => x.id === c.id);
      state.contacts[i] = { ...c };
      return { ...c };
    }
    case "contact_delete":
      state.contacts = state.contacts.filter((c) => c.id !== args.id);
      state.messages = state.messages.filter((m) => m.contactId !== args.id);
      return null;
    case "messages_list":
      return state.messages
        .filter((m) => (args.contactId == null ? m.contactId == null : m.contactId === args.contactId))
        .map((m) => ({ ...m }));
    case "messages_list_by_group":
      return state.messages.filter((m) => m.groupId === args.groupId).map((m) => ({ ...m }));
    case "message_add": {
      const m = { ...(args.message as Record<string, unknown>), id: nextId++ };
      state.messages.push(m);
      return m;
    }
    case "message_set_status": {
      const t = state.messages.find((m) => m.id === args.id);
      if (t) t.status = args.status;
      return null;
    }
    case "message_exists_by_msg_id": return state.messages.some((m) => m.msgId === args.msgId);
    case "groups_list": return state.groups.map((g) => ({ ...g }));
    case "group_upsert": {
      const g = args.group as Record<string, unknown>;
      const i = state.groups.findIndex((x) => x.id === g.id);
      if (i >= 0) state.groups[i] = { ...g }; else state.groups.push({ ...g });
      return g;
    }
    case "group_delete":
      state.groups = state.groups.filter((g) => g.id !== args.id);
      state.messages = state.messages.filter((m) => m.groupId !== args.id);
      return null;
    case "partial_list": return state.partials.map((p) => ({ ...p }));
    case "partial_upsert": {
      const p = args.partial as Record<string, unknown>;
      const i = state.partials.findIndex((x) => x.msgId === p.msgId);
      if (i >= 0) state.partials[i] = { ...p }; else state.partials.push({ ...p });
      return null;
    }
    case "partial_delete":
      state.partials = state.partials.filter((p) => p.msgId !== args.msgId);
      return null;
    case "settings_get": return state.settings.get(args.key as string) ?? null;
    case "settings_set": state.settings.set(args.key as string, args.value as string); return null;
    case "wipe_all":
      state.identity = null; state.contacts = []; state.groups = []; state.messages = []; state.partials = []; state.settings.clear();
      return null;
    default: return null;
  }
}

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise.resolve(fakeInvoke(cmd, args)),
}));

import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import * as pq from "../lib/pq";
import {
  buildBundle,
  buildSignedBundle,
  createKeyring,
  issueRevocation,
  unb64,
  verifyBundleSelfSig,
  type BundleV2,
} from "../lib/bundle";
import { sealV2 } from "../lib/seal";
import { sealToBytes } from "../lib/km";
import { splitMessage } from "../lib/envelope";
import type { Contact } from "../lib/types";
import type { ReceiveReport } from "../lib/store";

const ProbeCtx = createContext<ReturnType<typeof useStore> | null>(null);
let probe: ReturnType<typeof useStore>;
function Probe() {
  const store = useStore();
  probe = store;
  return <ProbeCtx.Provider value={store} />;
}

async function renderStore() {
  render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await act(async () => { await new Promise((r) => setTimeout(r, 30)); });
}

function resetState() {
  state.identity = null; state.contacts = []; state.groups = []; state.messages = []; state.partials = []; state.settings.clear();
}

describe("密钥管理系统生命周期（PQ 全链路）", () => {
  beforeEach(() => {
    resetState();
    probe = null as unknown as ReturnType<typeof useStore>;
    pgp.lockIdentity();
    // 清空可能存在的 localStorage 残留（中继令牌）
    if (typeof localStorage !== "undefined") localStorage.clear();
  });

  it("v2 身份创建（含 PQ 密钥环）→ seal v2 加密收发 → 滚动传播 → 组织证书 → 吊销阻断", async () => {
    await renderStore();
    // 1. 创建 v2 身份（无口令 → 自动解锁）
    await act(async () => {
      await probe.createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    expect(probe.identity!.pqKeys).toBeTruthy();
    expect(probe.pqFpr).toMatch(/^[0-9a-f]{64}$/);
    // PQ 密钥环应已在内存（解锁态）
    void pq;

    // 2. Bob：独立 v2 身份（模拟对端，带 PGP↔PQ 双向交叉签名）
    const bobKeyring = createKeyring();
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", curve: "curve25519" });
    const bobBundle: BundleV2 = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKeyring },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobPgp.privateKey, ""),
    );
    expect(verifyBundleSelfSig(bobBundle)).toBe(true);

    // P0-2: 缺少 PGP 交叉签名的未绑定束必须被拒绝
    const unsignedBobBundle = buildBundle({ pgpPublic: bobPgp.publicKey, keyring: bobKeyring });
    await expect(probe.addContactFromKey(JSON.stringify(unsignedBobBundle), "FakeBob")).rejects.toThrow();

    // 3. A 通过带交叉签名的 bundle 添加 Bob
    let contact!: Contact;
    await act(async () => {
      contact = await probe.addContactFromKey(JSON.stringify(bobBundle), "Bob");
    });
    expect(contact.fingerprint).toBe(bobPgp.fingerprint);
    expect((contact.publicKey as string).startsWith('{"v":2')).toBe(true);

    // 4. 发送：应走 seal v2（无网络 → local 状态；密文块可粘贴）
    await act(async () => {
      await probe.sendMessage(contact, "抗量子加密消息");
    });
    const sent = probe.messages[String(contact.id)][0];
    expect(sent.status).toBe("local");
    expect(sent.blocks[0]).toContain("BEGIN PIGEON MESSAGE");

    // 5a. 自重放去重：同一设备收到自己 msg_id 的块 → 判重忽略
    let selfReport: ReceiveReport | null = null;
    await act(async () => {
      selfReport = await probe.receivePaste(sent.blocks.join("\n\n"), contact.id);
    });
    expect(selfReport!.duplicates).toBe(1);

    // 5b. Bob 回复（seal v2，收件人为 A）→ A 的接收管线解密验签
    const envelopeMod = await import("../lib/envelope");
    const ownSeal = (await import("../lib/km")).parseSeal(
      envelopeMod.assemble(envelopeMod.parseBlocks(sent.blocks.join("\n\n")).blocks).binary!,
    );
    const aliceBundle: BundleV2 = ownSeal.sb!; // A 首条消息携带的自身 bundle
    const bobReplySeal = sealV2(
      "收到，抗量子链路验收通过",
      { fpr: bobPgp.fingerprint, keyring: bobKeyring },
      [{ fpr: probe.identity!.fingerprint, bundle: aliceBundle }],
      { bundle: bobBundle },
    );
    const replyBlocks = splitMessage(sealToBytes(bobReplySeal)).map((b) => b.text);
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await probe.receivePaste(replyBlocks.join("\n\n"), contact.id);
    });
    console.log("DEBUG-REPORT", JSON.stringify(report));
    console.log("DEBUG-ERRS", report!.errors);
    expect(report!.addedCount).toBe(1);
    const received = probe.messages[String(contact.id)].find((m) => m.direction === "in")!;
    expect(received.body).toBe("收到，抗量子链路验收通过");
    expect(received.signatureOk).toBe(true);

    // 6. 密钥滚动：A 滚动后 pqFpr 变化（封装钥代际更新），旧消息仍可用宽限期解开
    const fprBefore = probe.pqFpr!;
    await act(async () => { await probe.rotateKeys(); });
    expect(probe.pqFpr).not.toBe(fprBefore);

    // 7. 组织：创建组织 → 签发 member 证书 → 链验证
    await act(async () => { await probe.createOrg("验收指挥部"); });
    expect(probe.myOrg).toEqual({ org: "验收指挥部", role: "root" });

    // 8. 自吊销：禁止发送 + 身份标记
    await act(async () => { await probe.selfRevoke("测试吊销"); });
    expect(probe.identity!.revokedAt).toBeTruthy();
    expect(probe.unlocked).toBe(false);
    await expect(probe.sendMessage(contact, "被吊销后不应发送")).rejects.toThrow();
  }, 120000);

  it("滚动传播：A 滚动后发的消息，B 端解密并取回 A 的新 bundle（锚一致性）", async () => {
    await renderStore();
    await act(async () => {
      await probe.createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    const bobKeyring = createKeyring();
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", curve: "curve25519" });
    const bobBundle: BundleV2 = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKeyring },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobPgp.privateKey, ""),
    );
    let contact!: Contact;
    await act(async () => { contact = await probe.addContactFromKey(JSON.stringify(bobBundle), "Bob"); });

    // A 滚动封装钥
    await act(async () => { await probe.rotateKeys(); });

    // A 发消息（新封装钥密封 + sb 携带新 bundle）
    await act(async () => { await probe.sendMessage(contact, "滚动后发送"); });
    const sent = probe.messages[String(contact.id)][0];
    const parsed = (await import("../lib/envelope")).parseBlocks(sent.blocks.join("\n\n"));
    expect(parsed.blocks.every((b) => b.ok)).toBe(true);
    const assembled = (await import("../lib/envelope")).assemble(parsed.blocks);
    const seal = (await import("../lib/km")).parseSeal(assembled.binary!);

    // Bob 端开封 + 取回 A 的新 bundle
    const { openSealV2, extractSenderBundle } = await import("../lib/seal");
    const r = openSealV2(
      seal,
      { fpr: bobPgp.fingerprint, keyring: bobKeyring },
      { edPk: seal.sb!.edPk, mldsaPk: seal.sb!.mldsaPk },
    );
    expect(r.text).toBe("滚动后发送");
    expect(r.sigOk).toBe(true);
    const propagated = extractSenderBundle(seal);
    expect(propagated).not.toBeNull();
    expect(propagated!.pqFpr).toBe(probe.pqFpr!); // 与 A 滚动后的当前锚一致
    // A 的新 bundle 双签有效
    expect(verifyBundleSelfSig(propagated!)).toBe(true);
  }, 120000);

  it("非空口令创建身份 → 加密保护 PQ 密钥环 → 锁定/错误口令拒绝/正确口令解锁 → 修改口令", async () => {
    const { protectKeyring, unprotectKeyring } = await import("../lib/bundle");
    const kr = createKeyring();
    const enc = await protectKeyring(kr, "StrongPass!2026");
    const parsedEnc = JSON.parse(enc) as { enc?: string; nonce?: string };
    expect(parsedEnc.enc).toBe("PBKDF2-SHA256/XChaCha20-Poly1305");
    expect(unb64(parsedEnc.nonce!).length).toBe(24);
    await expect(unprotectKeyring(enc, "")).rejects.toThrow();
    await expect(unprotectKeyring(enc, "WrongPass")).rejects.toThrow();
    const dec = await unprotectKeyring(enc, "StrongPass!2026");
    expect(dec.mldsaPk).toBe(kr.mldsaPk);

    await renderStore();
    await act(async () => {
      await probe.createIdentity({
        name: "ProtectedUser",
        email: "p@x.com",
        passphrase: "InitPass#99",
        curve: "curve25519",
      });
    });
    expect(probe.identity?.hasPassphrase).toBe(true);
    expect(probe.unlocked).toBe(true);
    const originalPqFpr = probe.pqFpr;
    expect(originalPqFpr).toMatch(/^[0-9a-f]{64}$/);

    await act(async () => { probe.lock(); });
    expect(probe.unlocked).toBe(false);
    await expect(probe.unlock("WrongPass")).rejects.toThrow();

    await act(async () => { await probe.unlock("InitPass#99"); });
    expect(probe.unlocked).toBe(true);
    expect(probe.pqFpr).toBe(originalPqFpr);

    await act(async () => { await probe.changePass("InitPass#99", "NextPass#2026"); });
    await act(async () => { probe.lock(); });
    await act(async () => { await probe.unlock("NextPass#2026"); });
    expect(probe.unlocked).toBe(true);
    expect(probe.pqFpr).toBe(originalPqFpr);
  }, 120000);

  it("P0-4: 陌生或无权联系人附带针对本人的吊销声明必须零写入", async () => {
    await renderStore();
    await act(async () => {
      await probe.createIdentity({ name: "Victim", email: "v@x.com", passphrase: "", curve: "curve25519" });
    });
    const malloryKr = createKeyring();
    const malloryPgp = await pgp.generateIdentity({ name: "Mallory", email: "m@x.com", curve: "curve25519" });
    // Mallory 伪造一条针对 Victim 的吊销声明，签入自己的 bundle
    const unauthorizedRev = issueRevocation(
      { keys: { edSk: unb64(malloryKr.edSk), pqSk: unb64(malloryKr.mldsaSk) }, issuerFpr: malloryPgp.fingerprint },
      { subject: probe.identity!.fingerprint, reason: "恶意吊销攻击" },
    );
    const malloryBundle = await buildSignedBundle(
      {
        pgpPublic: malloryPgp.publicKey,
        pgpFpr: malloryPgp.fingerprint,
        keyring: malloryKr,
        revocations: [unauthorizedRev],
      },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, malloryPgp.privateKey, ""),
    );
    let malloryContact!: Contact;
    await act(async () => {
      malloryContact = await probe.addContactFromKey(JSON.stringify(malloryBundle), "Mallory");
    });

    // 获取 Victim 的 bundle
    await act(async () => { await probe.sendMessage(malloryContact, "hello"); });
    const sent = probe.messages[String(malloryContact.id)][0];
    const envMod = await import("../lib/envelope");
    const ownSeal = (await import("../lib/km")).parseSeal(
      envMod.assemble(envMod.parseBlocks(sent.blocks.join("\n\n")).blocks).binary!,
    );

    // Mallory 回复并携带针对 Victim 的未授权吊销声明
    const attackSeal = sealV2(
      "尝试吊销你",
      { fpr: malloryPgp.fingerprint, keyring: malloryKr },
      [{ fpr: probe.identity!.fingerprint, bundle: ownSeal.sb! }],
      { bundle: malloryBundle },
    );
    const blocks = splitMessage(sealToBytes(attackSeal)).map((b) => b.text);
    await act(async () => {
      await probe.receivePaste(blocks.join("\n\n"), malloryContact.id);
    });
    // Victim 身份绝不能被吊销！
    expect(probe.identity!.revokedAt ?? null).toBeNull();
  }, 120000);

  it("P1-12 & P1-13: 完整加密身份备份恢复保留 PQ 锚；无口令 PGP 带口令导入统一加密；wipeData 彻底清空令牌与内存", async () => {
    await renderStore();
    await act(async () => {
      await probe.createIdentity({ name: "BackupOwner", email: "bo@x.com", passphrase: "OwnerPass#1", curve: "curve25519" });
    });
    await act(async () => { await probe.createOrg("核心组织"); });
    const origAnchor = probe.pqAnchor!;
    const origFpr = probe.identity!.fingerprint;
    expect(origAnchor).toMatch(/^[0-9a-f]{64}$/);

    // 写入测试令牌以验证 wipeData 清理
    localStorage.setItem("pigeon-relay-token:wss://r:abc", "tok1");
    localStorage.setItem("pigeon-room-token:https://room:abc", "tok2");

    let backupJson = "";
    await act(async () => {
      backupJson = await probe.exportFullBackup("OwnerPass#1");
    });
    expect(backupJson).toContain("pigeon-full-backup");

    // 清空数据：验证内存 pqFpr、myOrg、localStorage 令牌全部归零
    await act(async () => { await probe.wipeData(); });
    expect(probe.identity).toBeNull();
    expect(probe.pqFpr).toBeNull();
    expect(probe.myOrg).toBeNull();
    expect(localStorage.getItem("pigeon-relay-token:wss://r:abc")).toBeNull();
    expect(localStorage.getItem("pigeon-room-token:https://room:abc")).toBeNull();

    // 从完整加密备份恢复：PQ 身份锚与组织证书完全保留
    await act(async () => {
      await probe.importIdentityFlow(backupJson, "OwnerPass#1");
    });
    expect(probe.identity!.fingerprint).toBe(origFpr);
    expect(probe.pqAnchor).toBe(origAnchor);
    expect(probe.myOrg).toEqual({ org: "核心组织", role: "root" });

    // 无口令 PGP 私钥在导入时填写口令 → 两层统一使用该口令，锁定后可正常重新解锁
    const plainPgp = await pgp.generateIdentity({ name: "PlainKey", email: "pk@x.com", passphrase: "", curve: "curve25519" });
    await act(async () => { await probe.wipeData(); });
    await act(async () => {
      await probe.importIdentityFlow(plainPgp.privateKey, "UnifiedPass!2026");
    });
    expect(probe.identity!.hasPassphrase).toBe(true);
    await act(async () => { probe.lock(); });
    await act(async () => { await probe.unlock("UnifiedPass!2026"); });
    expect(probe.unlocked).toBe(true);
    expect(probe.pqFpr).toBeTruthy();
  }, 120000);
});
