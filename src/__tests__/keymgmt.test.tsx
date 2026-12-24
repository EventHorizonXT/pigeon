// @vitest-environment jsdom
// 密钥管理系统全生命周期测试：v2 身份 → seal v2 收发 → 密钥滚动传播 → 组织证书 → 吊销阻断
import React from "react";
import { describe, expect, it, beforeEach, afterEach, vi } from "vitest";
import { render, act, cleanup, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mockDb.invoke(cmd, args),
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

// P2-09: 每个用例独立渲染并 waitFor(ready)，彻底消除全局 probe 竞争与 setTimeout(30) 偶发抖动
async function mountStore() {
  let latest!: ReturnType<typeof useStore>;
  function Harness() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider>
      <Harness />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { getStore: () => latest, unmount: view.unmount };
}

describe("密钥管理系统生命周期（PQ 全链路）", () => {
  beforeEach(() => {
    mockDb.reset();
    pgp.lockIdentity();
    if (typeof localStorage !== "undefined") localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    pgp.lockIdentity();
  });

  it("v2 身份创建（含 PQ 密钥环）→ seal v2 加密收发 → 滚动传播 → 组织证书 → 吊销阻断", async () => {
    const { getStore } = await mountStore();
    // 1. 创建 v2 身份（无口令 → 自动解锁）
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    expect(getStore().identity!.pqKeys).toBeTruthy();
    expect(getStore().pqFpr).toMatch(/^[0-9a-f]{64}$/);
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
    await expect(getStore().addContactFromKey(JSON.stringify(unsignedBobBundle), "FakeBob")).rejects.toThrow();

    // 3. A 通过带交叉签名的 bundle 添加 Bob
    let contact!: Contact;
    await act(async () => {
      contact = await getStore().addContactFromKey(JSON.stringify(bobBundle), "Bob");
    });
    expect(contact.fingerprint).toBe(bobPgp.fingerprint);
    expect((contact.publicKey as string).startsWith('{"v":2')).toBe(true);

    // 4. 发送：应走 seal v2（无网络 → local 状态；密文块可粘贴）
    await act(async () => {
      await getStore().sendMessage(contact, "抗量子加密消息");
    });
    const sent = getStore().messages[String(contact.id)][0];
    expect(sent.status).toBe("local");
    expect(sent.blocks[0]).toContain("BEGIN PIGEON MESSAGE");

    // 5a. 自重放去重：同一设备收到自己 msg_id 的块 → 判重忽略
    let selfReport: ReceiveReport | null = null;
    await act(async () => {
      selfReport = await getStore().receivePaste(sent.blocks.join("\n\n"), contact.id);
    });
    expect(selfReport!.duplicates).toBe(1);

    // 5b. Bob 回复（seal v2，收件人为 A）→ A 的接收管线解密验签
    const envelopeMod = await import("../lib/envelope");
    const ownSeal = (await import("../lib/km")).parseSeal(
      envelopeMod.assemble(envelopeMod.parseBlocks(sent.blocks.join("\n\n")).blocks).binary!,
    );
    const aliceBundle: BundleV2 = ownSeal.sb!;
    const bobReplySeal = sealV2(
      "收到，抗量子链路验收通过",
      { fpr: bobPgp.fingerprint, keyring: bobKeyring },
      [{ fpr: getStore().identity!.fingerprint, bundle: aliceBundle }],
      { bundle: bobBundle },
    );
    const replyBlocks = splitMessage(sealToBytes(bobReplySeal)).map((b) => b.text);
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await getStore().receivePaste(replyBlocks.join("\n\n"), contact.id);
    });
    expect(report!.addedCount).toBe(1);
    const received = getStore().messages[String(contact.id)].find((m) => m.direction === "in")!;
    expect(received.body).toBe("收到，抗量子链路验收通过");
    expect(received.signatureOk).toBe(true);

    // 6. 密钥滚动：A 滚动后 pqFpr 变化（封装钥代际更新），旧消息仍可用宽限期解开
    const fprBefore = getStore().pqFpr!;
    await act(async () => { await getStore().rotateKeys(); });
    expect(getStore().pqFpr).not.toBe(fprBefore);

    // 7. 组织：创建组织 → 签发 member 证书 → 链验证
    await act(async () => { await getStore().createOrg("验收指挥部"); });
    expect(getStore().myOrg).toEqual({ org: "验收指挥部", role: "root" });

    // 8. 自吊销：禁止发送 + 持久化标记吊销 + 锁定清空内存态身份
    await act(async () => { await getStore().selfRevoke("测试吊销"); });
    expect(mockDb.db.identity!.revokedAt).toBeTruthy();
    expect(getStore().unlocked).toBe(false);
    await expect(getStore().sendMessage(contact, "被吊销后不应发送")).rejects.toThrow();
  }, 120000);

  it("滚动传播：A 滚动后发的消息，B 端解密并取回 A 的新 bundle（锚一致性）", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    const bobKeyring = createKeyring();
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", curve: "curve25519" });
    const bobBundle: BundleV2 = await buildSignedBundle(
      { pgpPublic: bobPgp.publicKey, pgpFpr: bobPgp.fingerprint, keyring: bobKeyring },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, bobPgp.privateKey, ""),
    );
    let contact!: Contact;
    await act(async () => { contact = await getStore().addContactFromKey(JSON.stringify(bobBundle), "Bob"); });

    await act(async () => { await getStore().rotateKeys(); });
    await act(async () => { await getStore().sendMessage(contact, "滚动后发送"); });
    const sent = getStore().messages[String(contact.id)][0];
    const parsed = (await import("../lib/envelope")).parseBlocks(sent.blocks.join("\n\n"));
    expect(parsed.blocks.every((b) => b.ok)).toBe(true);
    const assembled = (await import("../lib/envelope")).assemble(parsed.blocks);
    const seal = (await import("../lib/km")).parseSeal(assembled.binary!);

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
    expect(propagated!.pqFpr).toBe(getStore().pqFpr!);
    expect(verifyBundleSelfSig(propagated!)).toBe(true);
  }, 120000);

  it("非空口令创建身份 → 加密保护 PQ 密钥环 → 锁定/错误口令拒绝/正确口令解锁 → 修改口令", async () => {
    const { protectKeyring, unprotectKeyring } = await import("../lib/bundle");
    const kr = createKeyring();
    const enc = await protectKeyring(kr, "StrongPass!2026");
    const parsedEnc = JSON.parse(enc) as { v?: number; kdf?: string; enc?: string; mKiB?: number; t?: number; p?: number; nonce?: string };
    expect(parsedEnc.v).toBe(2);
    expect(parsedEnc.kdf).toBe("ARGON2ID");
    expect(parsedEnc.enc).toBe("ARGON2ID/XChaCha20-Poly1305");
    expect(parsedEnc.mKiB).toBe(32_768);
    expect(parsedEnc.t).toBe(3);
    expect(parsedEnc.p).toBe(1);
    expect(unb64(parsedEnc.nonce!).length).toBe(24);
    await expect(unprotectKeyring(enc, "")).rejects.toThrow();
    await expect(unprotectKeyring(enc, "WrongPass")).rejects.toThrow();
    const dec = await unprotectKeyring(enc, "StrongPass!2026");
    expect(dec.mldsaPk).toBe(kr.mldsaPk);

    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({
        name: "ProtectedUser",
        email: "p@x.com",
        passphrase: "InitPass#99",
        curve: "curve25519",
      });
    });
    expect(getStore().identity?.hasPassphrase).toBe(true);
    expect(getStore().unlocked).toBe(true);
    const originalPqFpr = getStore().pqFpr;
    expect(originalPqFpr).toMatch(/^[0-9a-f]{64}$/);

    await act(async () => { getStore().lock(); });
    expect(getStore().unlocked).toBe(false);
    await expect(getStore().unlock("WrongPass")).rejects.toThrow();

    await act(async () => { await getStore().unlock("InitPass#99"); });
    expect(getStore().unlocked).toBe(true);
    expect(getStore().pqFpr).toBe(originalPqFpr);

    await act(async () => { await getStore().changePass("InitPass#99", "NextPass#2026"); });
    await act(async () => { getStore().lock(); });
    await act(async () => { await getStore().unlock("NextPass#2026"); });
    expect(getStore().unlocked).toBe(true);
    expect(getStore().pqFpr).toBe(originalPqFpr);
  }, 120000);

  it("P0-4: 陌生或无权联系人附带针对本人的吊销声明必须零写入", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Victim", email: "v@x.com", passphrase: "", curve: "curve25519" });
    });
    const malloryKr = createKeyring();
    const malloryPgp = await pgp.generateIdentity({ name: "Mallory", email: "m@x.com", curve: "curve25519" });
    const unauthorizedRev = issueRevocation(
      { keys: { edSk: unb64(malloryKr.edSk), pqSk: unb64(malloryKr.mldsaSk) }, issuerFpr: malloryPgp.fingerprint },
      { subject: getStore().identity!.fingerprint, reason: "恶意吊销攻击" },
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
      malloryContact = await getStore().addContactFromKey(JSON.stringify(malloryBundle), "Mallory");
    });

    await act(async () => { await getStore().sendMessage(malloryContact, "hello"); });
    const sent = getStore().messages[String(malloryContact.id)][0];
    const envMod = await import("../lib/envelope");
    const ownSeal = (await import("../lib/km")).parseSeal(
      envMod.assemble(envMod.parseBlocks(sent.blocks.join("\n\n")).blocks).binary!,
    );

    const attackSeal = sealV2(
      "尝试吊销你",
      { fpr: malloryPgp.fingerprint, keyring: malloryKr },
      [{ fpr: getStore().identity!.fingerprint, bundle: ownSeal.sb! }],
      { bundle: malloryBundle },
    );
    const blocks = splitMessage(sealToBytes(attackSeal)).map((b) => b.text);
    await act(async () => {
      await getStore().receivePaste(blocks.join("\n\n"), malloryContact.id);
    });
    expect(getStore().identity!.revokedAt ?? null).toBeNull();
  }, 120000);

  it("P0-05 & P1-12 & P1-13: 独立备份口令导出可仅凭备份口令无损恢复并保留 PQ 锚；无口令 PGP 带口令导入统一加密；wipeData 彻底清空", async () => {
    const { getStore } = await mountStore();
    await act(async () => {
      await getStore().createIdentity({ name: "BackupOwner", email: "bo@x.com", passphrase: "OwnerPass#1", curve: "curve25519" });
    });
    await act(async () => { await getStore().createOrg("核心组织"); });
    const origAnchor = getStore().pqAnchor!;
    const origFpr = getStore().identity!.fingerprint;
    expect(origAnchor).toMatch(/^[0-9a-f]{64}$/);

    localStorage.setItem("pigeon-relay-token:wss://r:abc", "tok1");
    localStorage.setItem("pigeon-room-token:https://room:abc", "tok2");

    // P0-05: 备份口令 B 与主口令 A 不同，仍必须能仅凭 B 独立恢复！
    let backupJson = "";
    await act(async () => {
      backupJson = await getStore().exportFullBackup("IndependentBackup#2026");
    });
    expect(backupJson).toContain("pigeon-full-backup");

    await act(async () => { await getStore().wipeData(); });
    expect(getStore().identity).toBeNull();
    expect(getStore().pqFpr).toBeNull();
    expect(getStore().myOrg).toBeNull();
    expect(localStorage.getItem("pigeon-relay-token:wss://r:abc")).toBeNull();
    expect(localStorage.getItem("pigeon-room-token:https://room:abc")).toBeNull();

    // 仅输入备份口令 B 即可完整恢复，且恢复后使用 B 解锁
    await act(async () => {
      await getStore().importIdentityFlow(backupJson, "IndependentBackup#2026");
    });
    expect(getStore().identity!.fingerprint).toBe(origFpr);
    expect(getStore().pqAnchor).toBe(origAnchor);
    expect(getStore().myOrg).toEqual({ org: "核心组织", role: "root" });
    await act(async () => { getStore().lock(); });
    await act(async () => { await getStore().unlock("IndependentBackup#2026"); });
    expect(getStore().unlocked).toBe(true);

    // 无口令 PGP 私钥在导入时填写新本机口令 → 两层统一使用该口令，锁定后可正常重新解锁
    const plainPgp = await pgp.generateIdentity({ name: "PlainKey", email: "pk@x.com", passphrase: "", curve: "curve25519" });
    await act(async () => { await getStore().wipeData(); });
    await act(async () => {
      await getStore().importIdentityFlow(plainPgp.privateKey, "UnifiedPass!2026");
    });
    expect(getStore().identity!.hasPassphrase).toBe(true);
    await act(async () => { getStore().lock(); });
    await act(async () => { await getStore().unlock("UnifiedPass!2026"); });
    expect(getStore().unlocked).toBe(true);
    expect(getStore().pqFpr).toBeTruthy();
  }, 120000);
});
