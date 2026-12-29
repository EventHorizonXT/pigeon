// @vitest-environment jsdom
// 集成测试：用内存版假 invoke 模拟 Rust 存储，验证 store 的完整收发编排
import React from "react";
import { describe, expect, it, beforeEach, afterEach, vi } from "vitest";
import { render, act, cleanup, waitFor } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

const mockDb = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mockDb.invoke(cmd, args),
}));

import { StoreProvider, useStore, type ReceiveReport } from "../lib/store";
import { tauri } from "../lib/db";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import { decryptLocalStringWithSession } from "../lib/pqSession";
import * as pgp from "../lib/pgp";
import { splitMessage } from "../lib/envelope";
import type { Contact } from "../lib/types";

async function renderStore() {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const view = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { getStore: () => latest, unmount: view.unmount };
}

describe("密鸽端到端收发编排（模拟不可靠信道）", () => {
  beforeEach(() => {
    mockDb.reset();
    pgp.lockIdentity();
  });

  afterEach(() => {
    cleanup();
  });

  it("解锁分批读后统一排序，刷新期间的新消息不被旧高水位覆盖", async () => {
    const { getStore } = await renderStore();
    const peer = await pgp.generateIdentity({ name: "Peer", email: "", curve: "curve25519" });
    let contact!: Contact;
    await act(async () => {
      await getStore().createIdentity({ name: "Local", email: "", passphrase: "", curve: "curve25519" });
      contact = await getStore().addContactFromKey(peer.publicKey, "Peer");
    });
    const now = Date.now();
    for (let i = 0; i < 257; i++) {
      await tauri.messageAdd({
        contactId: contact.id, groupId: null, direction: "in", body: "row-" + i, msgId: "test-" + i,
        blocks: [], signatureOk: true, status: "sent", senderFpr: contact.fingerprint, createdAt: now - i,
      });
    }
    act(() => getStore().lock());
    await act(async () => { await getStore().unlock(""); });
    const rows = () => getStore().messages[String(contact.id)];
    expect(rows()).toHaveLength(257);
    expect(rows()[0].body).toBe("row-256");
    expect(rows()[256].body).toBe("row-0");
    const list = tauri.messagesListPage;
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const spy = vi.spyOn(tauri, "messagesListPage").mockImplementationOnce(async (id, opts) => {
      const page = await list(id, opts);
      expect(page.hasMore).toBe(true);
      await pending;
      return page;
    });
    try {
      const refresh = getStore().refresh();
      await waitFor(() => expect(spy).toHaveBeenCalled());
      await act(async () => { await getStore().sendMessage(contact, "after snapshot"); });
      release();
      await act(async () => { await refresh; });
      expect(rows()).toHaveLength(258);
      expect(rows()[257].body).toBe("after snapshot");
    } finally {
      release();
      spy.mockRestore();
    }
  });

  it("重新解锁回收取回中断的孤立分片，保留已验证原件、可续传检查点和普通入站引用", async () => {
    const { getStore } = await renderStore();
    const peer = await pgp.generateIdentity({ name: "Peer", email: "", curve: "curve25519" });
    let contact!: Contact;
    await act(async () => {
      await getStore().createIdentity({ name: "Local", email: "", passphrase: "", curve: "curve25519" });
      contact = await getStore().addContactFromKey(peer.publicKey, "Peer");
    });
    const [partial, unverified, saved, resumable, shared] = ["1", "2", "3", "4", "5"].map((n) => n.repeat(32));
    const add = (storageId: string, synced: boolean) => tauri.messageAdd({
      contactId: contact.id, groupId: null, direction: "in",
      body: encodeAttachmentMessage({
        fileId: storageId, storageId, name: "sample.bin", mime: "application/octet-stream",
        size: 1, totalChunks: 1, sha256: "a".repeat(64), syncedFromOtherDevice: synced,
      }),
      msgId: storageId + String(synced), blocks: [], signatureOk: true, status: "sent",
      senderFpr: contact.fingerprint, createdAt: Date.now(),
    });
    for (const sid of [partial, unverified, saved, resumable, shared]) {
      await add(sid, true);
      await tauri.attachmentPutChunk(sid, 0, "AQ==");
    }
    await add(shared, false);
    await tauri.attachmentAssemble(unverified, 1);
    await tauri.attachmentAssemble(saved, 1);
    await tauri.attachmentMarkVerified(saved, { format: "pga2", sha256: "a".repeat(64), plainSize: 1, totalChunks: 1 });
    await tauri.fileTransferUpsert({
      storageId: resumable, fileId: resumable, direction: "in", senderFpr: contact.fingerprint!,
      contactId: contact.id, groupId: null, status: "receiving", verified: false, payload: "", updatedAt: Date.now(),
    });
    act(() => getStore().lock());
    await act(async () => { await getStore().unlock(""); });
    expect(mockDb.db.attChunks.has(partial + ":0")).toBe(false);
    expect((await tauri.attachmentInfo(unverified)).exists).toBe(false);
    expect((await tauri.attachmentInfo(saved)).verified).toBe(true);
    expect(mockDb.db.attChunks.has(resumable + ":0")).toBe(true);
    expect(mockDb.db.attChunks.has(shared + ":0")).toBe(true);
  });

  it("锁屏前的分片检查点删除失败晚到，不得把旧任务带进新会话的待删队列", async () => {
    const { getStore } = await renderStore();
    const [first, second] = await Promise.all(["First", "Second"].map((name) =>
      pgp.generateIdentity({ name, email: `${name}@example.org`, curve: "curve25519" }),
    ));
    let contacts!: Contact[];
    await act(async () => {
      await getStore().createIdentity({ name: "Local", email: "", passphrase: "", curve: "curve25519" });
      const a = await getStore().addContactFromKey(first.publicKey, "First");
      const b = await getStore().addContactFromKey(second.publicKey, "Second");
      contacts = [a, b];
    });
    const seed = (peer: Contact, storageId: string) => tauri.fileTransferUpsert({
      storageId, fileId: "a".repeat(32), senderFpr: peer.fingerprint!, direction: "in",
      contactId: peer.id, groupId: null, status: "pending-ooo", verified: false, payload: "", updatedAt: Date.now(),
    });
    const staleId = "ooo_old_checkpoint";
    await seed(contacts[0], staleId);
    let rejectDelete!: (e: Error) => void;
    const blocked = new Promise<void>((_, reject) => { rejectDelete = reject; });
    const spy = vi.spyOn(tauri, "fileTransferDelete").mockImplementationOnce(() => blocked);
    try {
      let removing!: Promise<void>;
      await act(async () => {
        removing = getStore().deleteContact(contacts[0].id);
        await waitFor(() => expect(spy).toHaveBeenCalled(), { timeout: 5000 });
      });
      act(() => getStore().lock());
      await act(async () => { await getStore().unlock(""); });
      expect(mockDb.db.fileTransfers.has(staleId)).toBe(false);
      await act(async () => {
        rejectDelete(new Error("late rejection"));
        await removing;
      });
      // 再次走待删队列持久化，检查旧请求没有重新登记已经清理的检查点。
      await seed(contacts[1], "ooo_new_checkpoint");
      await act(async () => { await getStore().deleteContact(contacts[1].id); });
      const raw = mockDb.db.settings.get("pendingAttachmentDeletionsEnc")!;
      const json = await decryptLocalStringWithSession(null, raw, "pending-att-deletions", { allowLegacyPlaintext: false });
      expect(JSON.parse(json)).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });

  it("创建身份 → 加联系人 → 发送 → 分两次粘贴接收（乱序+缺块）→ 重复与损坏检测", async () => {
    const { getStore } = await renderStore();
    expect(getStore().ready).toBe(true);

    // 1. 创建 Alice 身份（无口令 → 自动解锁）
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    expect(getStore().identity).not.toBeNull();
    expect(getStore().unlocked).toBe(true);

    // 2. Bob 的身份用于模拟对端
    const bob = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", curve: "curve25519" });
    let contact!: Contact;
    await act(async () => {
      contact = await getStore().addContactFromKey(bob.publicKey, "Bob");
    });
    expect(getStore().contacts).toHaveLength(1);

    // 3. Alice 加密发送 → 生成密文块
    await act(async () => {
      await getStore().sendMessage(contact, "第一条加密消息");
    });
    const sent = getStore().messages[String(contact.id)];
    expect(sent).toHaveLength(1);
    expect(sent[0].direction).toBe("out");
    expect(sent[0].blocks.length).toBeGreaterThanOrEqual(1);
    expect(sent[0].blocks[0]).toContain("BEGIN PIGEON MESSAGE");

    // 4. Bob 回信 → 切成多块（使用独立对端私钥加密，绝不污染 Alice 已解锁会话）
    const replyBinary = await pgp.encryptAndSignWithKey(
      "来自 Bob 的可靠回复，请查收。".repeat(20),
      getStore().identity!.publicKey,
      bob.privateKey,
      "",
    );
    const blocks = splitMessage(replyBinary, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks.length).toBeGreaterThanOrEqual(3);

    // 5. 第一次粘贴除第 1 块外的所有块（乱序）→ 传输中
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await getStore().receivePaste(blocks.slice(1).join("\n\n"), contact.id);
    });
    expect(report!.addedCount).toBe(0);
    expect(report!.progress).toHaveLength(1);
    expect(report!.progress[0].total).toBe(blocks.length);
    expect(report!.progress[0].missing).toEqual([1]);
    expect(getStore().partials).toHaveLength(1);
    expect(getStore().partials[0].contextContactId).toBe(contact.id);

    // 6. 第二次粘贴第 1 块 → 集齐自动解密入库并验签通过
    await act(async () => {
      report = await getStore().receivePaste(blocks[0], contact.id);
    });
    expect(report!.addedCount).toBe(1);
    expect(getStore().partials).toHaveLength(0);
    const inbox = getStore().messages[String(contact.id)];
    expect(inbox).toHaveLength(2);
    const received = inbox.find((m) => m.direction === "in")!;
    expect(received.body).toBe("来自 Bob 的可靠回复，请查收。".repeat(20));
    expect(received.signatureOk).toBe(true);

    // 7. 重复粘贴全部块 → 全部忽略
    await act(async () => {
      report = await getStore().receivePaste(blocks.join("\n"), contact.id);
    });
    expect(report!.duplicates).toBe(1);
    expect(getStore().messages[String(contact.id)]).toHaveLength(2);

    // 8. Bob 再发一条；其中一块在信道中被篡改 → 报损坏且不入库
    const ct2 = await pgp.encryptAndSignWithKey(
      "第二条密文消息，内容稍长一些。".repeat(10),
      getStore().identity!.publicKey,
      bob.privateKey,
      "",
    );
    const blocks2 = splitMessage(ct2, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks2.length).toBeGreaterThanOrEqual(2);
    const corruptIdx = blocks2[1].indexOf("\n\n") + 2;
    const orig = blocks2[1].charAt(corruptIdx);
    blocks2[1] =
      blocks2[1].slice(0, corruptIdx) +
      (orig === "A" ? "B" : "A") +
      blocks2[1].slice(corruptIdx + 1);
    await act(async () => {
      report = await getStore().receivePaste(blocks2.join("\n"), contact.id);
    });
    expect(report!.addedCount).toBe(0);
    expect(report!.progress[0].corrupt).toEqual([2]);
    expect(getStore().messages[String(contact.id)]).toHaveLength(2);
  }, 120000);

  it("发送者不在联系人中 → 消息进入未识别区", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    const mallory = await pgp.generateIdentity({ name: "Mallory", email: "m@x.com" });
    const ct = await pgp.encryptAndSignWithKey(
      "陌生人的消息",
      getStore().identity!.publicKey,
      mallory.privateKey,
      "",
    );
    const blocks = splitMessage(ct, { chunkSize: 1000 }).map((b) => b.text);
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await getStore().receivePaste(blocks.join("\n"), null);
    });
    expect(report!.addedCount).toBe(1);
    expect(getStore().messages["unknown"]).toHaveLength(1);
    expect(getStore().messages["unknown"][0].signatureOk).toBe(false);
    expect(getStore().messages["unknown"][0].body).toBe("陌生人的消息");
  }, 120000);

  it("非密文粘贴报告 noBlocks", async () => {
    const { getStore } = await renderStore();
    await act(async () => {
      await getStore().createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await getStore().receivePaste("普通文本，没有密文块", null);
    });
    expect(report!.noBlocks).toBe(true);
  }, 120000);
});
