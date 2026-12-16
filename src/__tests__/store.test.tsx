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

    // 4. Bob 回信 → 切成多块
    pgp.lockIdentity();
    await pgp.unlockIdentity(bob.privateKey, "");
    const replyBinary = await pgp.encryptFor("来自 Bob 的可靠回复，请查收。".repeat(20), getStore().identity!.publicKey);
    const blocks = splitMessage(replyBinary, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks.length).toBeGreaterThanOrEqual(3);
    pgp.lockIdentity();
    await pgp.unlockIdentity(getStore().identity!.privateKey, "");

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
    await pgp.unlockIdentity(bob.privateKey, "");
    const ct2 = await pgp.encryptFor("第二条密文消息，内容稍长一些。".repeat(10), getStore().identity!.publicKey);
    const blocks2 = splitMessage(ct2, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks2.length).toBeGreaterThanOrEqual(2);
    pgp.lockIdentity();
    await pgp.unlockIdentity(getStore().identity!.privateKey, "");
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
    await pgp.unlockIdentity(mallory.privateKey, "");
    const ct = await pgp.encryptFor("陌生人的消息", getStore().identity!.publicKey);
    pgp.lockIdentity();
    await pgp.unlockIdentity(getStore().identity!.privateKey, "");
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
