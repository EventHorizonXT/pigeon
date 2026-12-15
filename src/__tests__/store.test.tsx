// @vitest-environment jsdom
// 集成测试：用内存版假 invoke 模拟 Rust 存储，验证 store 的完整收发编排
import React from "react";
import { describe, expect, it, beforeEach, vi } from "vitest";
import { render, act } from "@testing-library/react";
import { createContext, useContext } from "react";

// ---- 假 invoke：内存版数据库（与 Rust 命令语义一致） ----

interface Row {
  [k: string]: unknown;
}
const state = {
  identity: null as Row | null,
  contacts: [] as Row[],
  groups: [] as Row[],
  messages: [] as Row[],
  partials: [] as Row[],
  settings: new Map<string, string>(),
};
let nextId = 1;

function fakeInvoke(cmd: string, args: Record<string, unknown> = {}): unknown {
  switch (cmd) {
    case "identity_get":
      return state.identity;
    case "identity_save":
      state.identity = { ...(args.identity as Row) };
      return state.identity;
    case "contacts_list":
      return state.contacts.map((c) => ({ ...c }));
    case "contact_add": {
      const c = { ...(args.contact as Row), id: nextId++ };
      state.contacts.push(c);
      return c;
    }
    case "contact_update": {
      const c = args.contact as Row;
      const idx = state.contacts.findIndex((x) => x.id === c.id);
      state.contacts[idx] = { ...c };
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
    case "message_add": {
      const m = { ...(args.message as Row), id: nextId++ };
      state.messages.push(m);
      return m;
    }
    case "message_exists_by_msg_id":
      return state.messages.some((m) => m.msgId === args.msgId);
    case "messages_list_by_group":
      return state.messages
        .filter((m) => m.groupId === args.groupId)
        .map((m) => ({ ...m }));
    case "message_set_status": {
      const target = state.messages.find((m) => m.id === args.id);
      if (target) target.status = args.status;
      return null;
    }
    case "groups_list":
      return state.groups.map((g) => ({ ...g }));
    case "group_upsert": {
      const g = args.group as Row;
      const idx = state.groups.findIndex((x) => x.id === g.id);
      if (idx >= 0) state.groups[idx] = { ...g };
      else state.groups.push({ ...g });
      return { ...g };
    }
    case "group_delete":
      state.groups = state.groups.filter((g) => g.id !== args.id);
      state.messages = state.messages.filter((m) => m.groupId !== args.id);
      return null;
    case "partial_list":
      return state.partials.map((p) => ({ ...p }));
    case "partial_upsert": {
      const p = args.partial as Row;
      const idx = state.partials.findIndex((x) => x.msgId === p.msgId);
      if (idx >= 0) state.partials[idx] = { ...p };
      else state.partials.push({ ...p });
      return null;
    }
    case "partial_delete":
      state.partials = state.partials.filter((p) => p.msgId !== args.msgId);
      return null;
    case "settings_get":
      return state.settings.get(args.key as string) ?? null;
    case "settings_set":
      state.settings.set(args.key as string, args.value as string);
      return null;
    default:
      return null;
  }
}

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise.resolve(fakeInvoke(cmd, args)),
}));

import { StoreProvider, useStore, type ReceiveReport } from "../lib/store";
import * as pgp from "../lib/pgp";
import { splitMessage } from "../lib/envelope";
import type { Contact } from "../lib/types";

function resetState() {
  state.identity = null;
  state.contacts = [];
  state.groups = [];
  state.messages = [];
  state.partials = [];
  state.settings.clear();
}

// 探针组件：把 store 暴露到外部
const ProbeCtx = createContext<ReturnType<typeof useStore> | null>(null);
export function useProbe() {
  const v = useContext(ProbeCtx);
  if (!v) throw new Error("no probe");
  return v;
}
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
  await act(async () => {
    await new Promise((r) => setTimeout(r, 20)); // 等待初始化 effect
  });
}

describe("密鸽端到端收发编排（模拟不可靠信道）", () => {
  beforeEach(() => {
    resetState();
    probe = null as unknown as ReturnType<typeof useStore>;
    pgp.lockIdentity();
  });

  it("创建身份 → 加联系人 → 发送 → 分两次粘贴接收（乱序+缺块）→ 重复与损坏检测", async () => {
    await renderStore();
    expect(probe.ready).toBe(true);

    // 1. 创建 Alice 身份（无口令 → 自动解锁）
    await act(async () => {
      await probe.createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    expect(probe.identity).not.toBeNull();
    expect(probe.unlocked).toBe(true);

    // 2. Bob 的身份用于模拟对端
    const bob = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", curve: "curve25519" });
    let contact!: Contact;
    await act(async () => {
      contact = await probe.addContactFromKey(bob.publicKey, "Bob");
    });
    expect(probe.contacts).toHaveLength(1);

    // 3. Alice 加密发送 → 生成密文块
    await act(async () => {
      await probe.sendMessage(contact, "第一条加密消息");
    });
    const sent = probe.messages[String(contact.id)];
    expect(sent).toHaveLength(1);
    expect(sent[0].direction).toBe("out");
    expect(sent[0].blocks.length).toBeGreaterThanOrEqual(1);
    expect(sent[0].blocks[0]).toContain("BEGIN PIGEON MESSAGE");

    // 4. Bob 回信 → 切成多块
    pgp.lockIdentity();
    await pgp.unlockIdentity(bob.privateKey, "");
    const replyBinary = await pgp.encryptFor("来自 Bob 的可靠回复，请查收。".repeat(20), probe.identity!.publicKey);
    const blocks = splitMessage(replyBinary, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks.length).toBeGreaterThanOrEqual(3);
    pgp.lockIdentity();
    await pgp.unlockIdentity(probe.identity!.privateKey, "");

    // 5. 第一次粘贴除第 1 块外的所有块（乱序）→ 传输中
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await probe.receivePaste(blocks.slice(1).join("\n\n"), contact.id);
    });
    expect(report!.addedCount).toBe(0);
    expect(report!.progress).toHaveLength(1);
    expect(report!.progress[0].total).toBe(blocks.length);
    expect(report!.progress[0].missing).toEqual([1]);
    expect(probe.partials).toHaveLength(1);
    expect(probe.partials[0].contextContactId).toBe(contact.id);

    // 6. 第二次粘贴第 1 块 → 集齐自动解密入库并验签通过
    await act(async () => {
      report = await probe.receivePaste(blocks[0], contact.id);
    });
    expect(report!.addedCount).toBe(1);
    expect(probe.partials).toHaveLength(0);
    const inbox = probe.messages[String(contact.id)];
    expect(inbox).toHaveLength(2);
    const received = inbox.find((m) => m.direction === "in")!;
    expect(received.body).toBe("来自 Bob 的可靠回复，请查收。".repeat(20));
    expect(received.signatureOk).toBe(true);

    // 7. 重复粘贴全部块 → 全部忽略
    await act(async () => {
      report = await probe.receivePaste(blocks.join("\n"), contact.id);
    });
    expect(report!.duplicates).toBe(1);
    expect(probe.messages[String(contact.id)]).toHaveLength(2);

    // 8. Bob 再发一条；其中一块在信道中被篡改 → 报损坏且不入库
    await pgp.unlockIdentity(bob.privateKey, "");
    const ct2 = await pgp.encryptFor("第二条密文消息，内容稍长一些。".repeat(10), probe.identity!.publicKey);
    const blocks2 = splitMessage(ct2, { chunkSize: 250 }).map((b) => b.text);
    expect(blocks2.length).toBeGreaterThanOrEqual(2);
    pgp.lockIdentity();
    await pgp.unlockIdentity(probe.identity!.privateKey, "");
    const corruptIdx = blocks2[1].indexOf("\n\n") + 2;
    const orig = blocks2[1].charAt(corruptIdx);
    blocks2[1] =
      blocks2[1].slice(0, corruptIdx) +
      (orig === "A" ? "B" : "A") +
      blocks2[1].slice(corruptIdx + 1);
    await act(async () => {
      report = await probe.receivePaste(blocks2.join("\n"), contact.id);
    });
    expect(report!.addedCount).toBe(0);
    expect(report!.progress[0].corrupt).toEqual([2]);
    expect(probe.messages[String(contact.id)]).toHaveLength(2);
  }, 120000);

  it("发送者不在联系人中 → 消息进入未识别区", async () => {
    await renderStore();
    await act(async () => {
      await probe.createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    const mallory = await pgp.generateIdentity({ name: "Mallory", email: "m@x.com" });
    await pgp.unlockIdentity(mallory.privateKey, "");
    const ct = await pgp.encryptFor("陌生人的消息", probe.identity!.publicKey);
    pgp.lockIdentity();
    await pgp.unlockIdentity(probe.identity!.privateKey, "");
    const blocks = splitMessage(ct, { chunkSize: 1000 }).map((b) => b.text);
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await probe.receivePaste(blocks.join("\n"), null);
    });
    expect(report!.addedCount).toBe(1);
    expect(probe.messages["unknown"]).toHaveLength(1);
    expect(probe.messages["unknown"][0].signatureOk).toBe(false);
    expect(probe.messages["unknown"][0].body).toBe("陌生人的消息");
  }, 120000);

  it("非密文粘贴报告 noBlocks", async () => {
    await renderStore();
    await act(async () => {
      await probe.createIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    });
    let report: ReceiveReport | null = null;
    await act(async () => {
      report = await probe.receivePaste("普通文本，没有密文块", null);
    });
    expect(report!.noBlocks).toBe(true);
  }, 120000);
});
