// 浏览器开发预览用的内存版存储 + 演示数据。
// 仅在非 Tauri 环境（npm run dev 直接开浏览器）时由 db.ts 调用；桌面应用中不会加载。
import { DEMO } from "./demoData.gen";
import { assertRequiredWriteSession } from "./sessionFence";
import {
  isOutgoingStatusDowngrade,
  isValidMessageStatus,
  normalizeMessageChannelStrict,
  normalizeMessageEndpointId,
  normalizeMessageEndpointIdStrict,
  REPLACE_ROLLED_BACK_PREFIX,
  validateAllowedOldStatuses,
  validateMessageAddContract,
  validateReplacementChannelStatusPair,
} from "./messageDbContract";
import type {
  Contact,
  ContactDeleteResult,
  Group,
  Identity,
  Message,
  PartialMessage,
  ProfileSummary,
  SecurityPosture,
  SettingEntry,
} from "./types";

/** 供跨层回归测试注入 Mock 确定性事务回滚故障（验证 R6-7 四端 [REPLACE_ROLLED_BACK] 对称映射） */
let mockFailNextReplaceRollback: string | null = null;
export function setMockFailNextReplaceRollback(reason: string | null): void {
  mockFailNextReplaceRollback = reason;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 把二进制密文切成演示信封块（与 lib/envelope 同格式） */
function envelopeBlocks(binary: Uint8Array, msgId: string, chunkSize = 1000): string[] {
  const total = Math.max(1, Math.ceil(binary.length / chunkSize));
  // 简易 CRC32
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  const crc = (b: Uint8Array) => {
    let c = 0xffffffff;
    for (const x of b) c = table[(c ^ x) & 0xff] ^ (c >>> 8);
    return ((c ^ 0xffffffff) >>> 0).toString(16).toUpperCase().padStart(8, "0");
  };
  const blocks: string[] = [];
  for (let i = 0; i < total; i++) {
    const chunk = binary.subarray(i * chunkSize, Math.min((i + 1) * chunkSize, binary.length));
    const b64 = bytesToBase64(chunk).replace(/(.{76})/g, "$1\n");
    blocks.push(
      `-----BEGIN PIGEON MESSAGE-----\nID: ${msgId}\nBLOCK: ${i + 1}/${total}\nCRC: ${crc(chunk)}\n\n${b64}\n-----END PIGEON MESSAGE-----`,
    );
  }
  return blocks;
}

const HOUR = 3600_000;
const now = Date.now();

interface State {
  identity: Identity | null;
  contacts: Contact[];
  groups: Group[];
  messages: Message[];
  partials: PartialMessage[];
  settings: Map<string, string>;
  activeProfileId: string;
  profiles: ProfileSummary[];
  lockGen: number;
}

function initState(): State {
  const identity: Identity = {
    name: "林川",
    email: "linchuan@example.com",
    publicKey: DEMO.alice.pub,
    privateKey: DEMO.alice.priv,
    fingerprint: DEMO.alice.fpr,
    curve: "curve25519",
    hasPassphrase: false,
    createdAt: now - 72 * HOUR,
  };
  const contacts: Contact[] = [
    { id: 1, name: "苏映雪", publicKey: DEMO.bob.pub, fingerprint: DEMO.bob.fpr, verified: true, createdAt: now - 48 * HOUR },
    { id: 2, name: "陈默", publicKey: DEMO.chen.pub, fingerprint: DEMO.chen.fpr, verified: false, createdAt: now - 30 * HOUR },
  ];
  const groups: Group[] = [
    {
      id: "g_demo00001",
      name: "项目协作群",
      creator: DEMO.bob.fpr,
      members: [DEMO.alice.fpr, DEMO.bob.fpr, DEMO.chen.fpr],
      createdAt: now - 24 * HOUR,
    },
  ];
  const sentBlocks = envelopeBlocks(b64ToBytes(DEMO.ctAliceSentB64), "DEMOSEND1");
  const messages: Message[] = [
    {
      id: 1,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "苏老师好，密钥已导入。以后项目文档都用密鸽传输，块可以拆开发，不怕丢。",
      msgId: "DEMOSEND1",
      blocks: sentBlocks,
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      createdAt: now - 20 * HOUR,
    },
    {
      id: 2,
      contactId: 1,
      groupId: null,
      direction: "in",
      body: "收到！明天上午十点老地方碰头，记得带上加密 U 盘。协议里第 3 块如果丢了我再补发。",
      msgId: "DEMORECV1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: DEMO.bob.fpr,
      createdAt: now - 19 * HOUR,
    },
    {
      id: 3,
      contactId: null,
      groupId: "g_demo00001",
      direction: "in",
      body: "大家在群里同步一下：新版协议文档已经放到共享目录，块编号规则有更新。",
      msgId: "DEMOGRP1",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: DEMO.chen.fpr,
      createdAt: now - 5 * HOUR,
    },
  ];
  const partials: PartialMessage[] = [
    {
      msgId: "DEMOPART1",
      total: 3,
      received: JSON.stringify({ 1: "AAAA", 3: "CCCC" }),
      contextContactId: 1,
      createdAt: now - 2 * HOUR,
    },
  ];
  return {
    identity,
    contacts,
    groups,
    messages,
    partials,
    settings: new Map([["blockSize", "1200"]]),
    activeProfileId: "default",
    profiles: [
      {
        id: "default",
        label: identity.name,
        fingerprintPrefix: identity.fingerprint.slice(0, 16).toLowerCase(),
        createdAt: identity.createdAt,
        lastUsedAt: now,
      },
    ],
    lockGen: 1,
  };
}

const LS_KEY = "pigeon-mock-state-v1"; // sessionStorage：每标签页独立，扛 reload 不共享
let state: State | null = null;

function serialize(s: State): string {
  return JSON.stringify({
    identity: s.identity,
    contacts: s.contacts,
    groups: s.groups,
    messages: s.messages,
    partials: s.partials,
    settings: [...s.settings.entries()],
    activeProfileId: s.activeProfileId,
    profiles: s.profiles,
    lockGen: s.lockGen,
  });
}

function deserialize(raw: string): State {
  const d = JSON.parse(raw);
  return {
    identity: d.identity,
    contacts: d.contacts ?? [],
    groups: d.groups ?? [],
    messages: d.messages ?? [],
    partials: d.partials ?? [],
    settings: new Map(d.settings ?? []),
    activeProfileId: typeof d.activeProfileId === "string" ? d.activeProfileId : "default",
    profiles: Array.isArray(d.profiles) && d.profiles.length > 0
      ? d.profiles
      : [
          {
            id: "default",
            label: d.identity?.name ?? "默认身份",
            fingerprintPrefix: d.identity?.fingerprint ? String(d.identity.fingerprint).slice(0, 16).toLowerCase() : null,
            createdAt: d.identity?.createdAt ?? Date.now(),
            lastUsedAt: Date.now(),
          },
        ],
    lockGen: typeof d.lockGen === "number" ? d.lockGen : 1,
  };
}

function persist() {
  try {
    if (!state) return;
    sessionStorage.setItem(LS_KEY, serialize(state));
  } catch { /* 忽略 */ }
}

function db(): State {
  if (!state) {
    try {
      const raw = sessionStorage.getItem(LS_KEY);
      state = raw ? deserialize(raw) : initState();
    } catch {
      state = initState();
    }
  }
  return state;
}

export async function mockInvoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  const s = db();
  // 变更在 switch 内同步完成后落盘
  setTimeout(() => { try { persist(); } catch { /* 忽略 */ } }, 0);
  const delay = <X,>(v: X): Promise<X> => new Promise((r) => setTimeout(() => r(v), 60));
  switch (cmd) {
    case "profile_list":
      return delay({
        activeProfileId: s.activeProfileId,
        profiles: s.profiles.map((p) => ({ ...p })),
      } as unknown as T);
    case "profile_create": {
      const id = `p_${Math.random().toString(16).slice(2, 14).padEnd(12, "0")}`;
      const label =
        typeof args.label === "string" && args.label.trim()
          ? args.label.trim().slice(0, 64)
          : `身份 ${s.profiles.length + 1}`;
      const ts = Date.now();
      const summary: ProfileSummary = { id, label, fingerprintPrefix: null, createdAt: ts, lastUsedAt: ts };
      s.profiles.push(summary);
      return delay({ ...summary } as unknown as T);
    }
    case "profile_switch": {
      const targetId = String(args.profileId ?? "");
      const found = s.profiles.find((p) => p.id === targetId);
      if (!found) throw new Error(`目标身份档案不存在: ${targetId}`);
      s.activeProfileId = targetId;
      found.lastUsedAt = Date.now();
      s.lockGen += 1;
      return delay({
        activeProfileId: s.activeProfileId,
        profiles: s.profiles.map((p) => ({ ...p })),
        lockGen: s.lockGen,
      } as unknown as T);
    }
    case "profile_update_meta": {
      const targetId = String(args.profileId ?? "");
      const found = s.profiles.find((p) => p.id === targetId);
      if (!found) throw new Error(`身份档案不存在: ${targetId}`);
      if (typeof args.label === "string" && args.label.trim()) {
        found.label = args.label.trim().slice(0, 64);
      }
      if (typeof args.fingerprintPrefix === "string") {
        const clean = args.fingerprintPrefix.replace(/[^0-9a-fA-F]/g, "").slice(0, 16).toLowerCase();
        found.fingerprintPrefix = clean || null;
      }
      return delay({ ...found } as unknown as T);
    }
    case "profile_delete": {
      const targetId = String(args.profileId ?? "");
      if (targetId === "default") {
        throw new Error("默认身份档案受保护，不可直接移除；如需清空该身份数据，请在设置中执行清除本机数据");
      }
      const remaining = s.profiles.filter((p) => p.id !== targetId);
      if (remaining.length === s.profiles.length) throw new Error(`目标身份档案不存在: ${targetId}`);
      s.profiles = remaining;
      if (s.activeProfileId === targetId) {
        s.activeProfileId = remaining.find((p) => p.id === "default")?.id ?? remaining[0].id;
      }
      s.lockGen += 1;
      return delay({
        activeProfileId: s.activeProfileId,
        profiles: s.profiles.map((p) => ({ ...p })),
        lockGen: s.lockGen,
      } as unknown as T);
    }
    case "security_posture": {
      const posture: SecurityPosture = {
        ramEncryptedCustody: false,
        kdfDefault: "ARGON2ID",
        coreDumpDisabled: false,
        dumpableDisabled: false,
        debuggerAttachBlocked: false,
        mlockSupported: false,
        backupExcluded: false,
        keystoreBackend: "web_browser_none",
      };
      return delay(posture as unknown as T);
    }
    case "identity_gate_status":
      return delay({
        exists: !!s.identity,
        hasPassphrase: !!s.identity?.hasPassphrase,
        workspaceEpoch: s.settings.get("workspace_epoch_v1") ?? "demo-1",
      } as unknown as T);
    case "identity_get":
      return delay(s.identity as unknown as T);
    case "identity_save":
      s.identity = { ...(args.identity as unknown as Identity) };
      return delay(s.identity as unknown as T);
    case "identity_create_if_empty":
      if (s.identity) throw new Error("本机已存在身份，已阻止覆盖");
      s.identity = { ...(args.identity as unknown as Identity) };
      s.settings.set("workspace_epoch_v1", `demo-${Date.now()}`);
      return delay({ identity: s.identity, workspaceEpoch: s.settings.get("workspace_epoch_v1")! } as unknown as T);
    case "identity_update_guarded":
      s.identity = { ...(args.identity as unknown as Identity) };
      s.settings.set("workspace_epoch_v1", `demo-${Date.now()}`);
      return delay({ identity: s.identity, workspaceEpoch: s.settings.get("workspace_epoch_v1")! } as unknown as T);
    case "restore_full_backup_atomic": {
      if (s.identity) throw new Error("本机已存在身份，无法覆盖恢复完整备份");
      s.identity = { ...(args.identity as unknown as Identity) };
      const entries = Array.isArray(args.settingsEntries) ? (args.settingsEntries as { key: string; value: string }[]) : [];
      for (const e of entries) s.settings.set(e.key, e.value);
      const nextEp = `demo-${Date.now()}`;
      s.settings.set("workspace_epoch_v1", nextEp);
      return delay({ identity: s.identity, workspaceEpoch: nextEp } as unknown as T);
    }
    case "settings_batch_set_guarded": {
      const entries = Array.isArray(args.entries) ? (args.entries as { key: string; value: string }[]) : [];
      for (const e of entries) s.settings.set(e.key, e.value);
      const curEp = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      const nextEp = args.advanceEpoch ? `demo-${Date.now()}` : curEp;
      s.settings.set("workspace_epoch_v1", nextEp);
      return delay({ workspaceEpoch: nextEp } as unknown as T);
    }
    case "message_update_body": {
      const target = s.messages.find((x) => x.id === args.id);
      if (target) target.body = String(args.body ?? "");
      return delay(null as unknown as T);
    }
    case "failed_unlock_increment": {
      const next = Number(s.settings.get("failed_unlock_count") ?? "0") + 1;
      s.settings.set("failed_unlock_count", String(next));
      const limit = Number(args.limit ?? 0);
      return delay({
        count: next, reachedLimit: limit > 0 && next >= limit,
        workspaceEpoch: s.settings.get("workspace_epoch_v1") ?? "demo-1",
      } as unknown as T);
    }
    case "failed_unlock_reset":
      s.settings.set("failed_unlock_count", "0");
      return delay({ workspaceEpoch: s.settings.get("workspace_epoch_v1") ?? "demo-1" } as unknown as T);
    case "file_transfer_list":
      return delay([] as unknown as T);
    case "contacts_list":
      return delay(s.contacts.map((c) => ({ ...c })) as unknown as T);
    case "contact_add": {
      const c = { ...(args.contact as unknown as Contact), id: Math.max(0, ...s.contacts.map((x) => x.id)) + 1 };
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      s.contacts.push(c);
      if (clockEntry) s.settings.set(clockEntry.key, clockEntry.value);
      return delay({ ...c } as unknown as T);
    }
    case "contact_update": {
      const c = args.contact as unknown as Contact;
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      const i = s.contacts.findIndex((x) => x.id === c.id);
      s.contacts[i] = { ...c };
      if (clockEntry) s.settings.set(clockEntry.key, clockEntry.value);
      return delay({ ...c } as unknown as T);
    }
    case "contact_delete":
      s.contacts = s.contacts.filter((c) => c.id !== args.id);
      s.messages = s.messages.filter((m) => m.contactId !== args.id);
      return delay(null as unknown as T);
    case "contact_delete_guarded": {
      const id = Number(args.id);
      const maxTs = typeof args.maxMessageCreatedAt === "number" ? args.maxMessageCreatedAt : null;
      const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
      const tombstoneEntry = (args.tombstoneEntry as SettingEntry | null | undefined) ?? null;
      const exists = s.contacts.some((c) => c.id === id);
      if (!exists) {
        if (clockEntry) s.settings.set(clockEntry.key, clockEntry.value);
        if (tombstoneEntry) s.settings.set(tombstoneEntry.key, tombstoneEntry.value);
        return delay({ deleted: false, reason: "not_found" } as ContactDeleteResult as unknown as T);
      }
      if (maxTs != null) {
        let latest = -Infinity;
        for (const m of s.messages) {
          if (m.contactId === id && m.createdAt > latest) latest = m.createdAt;
        }
        if (latest > maxTs) {
          return delay({ deleted: false, reason: "newer_message" } as ContactDeleteResult as unknown as T);
        }
      }
      s.contacts = s.contacts.filter((c) => c.id !== id);
      s.messages = s.messages.filter((m) => m.contactId !== id);
      if (clockEntry) s.settings.set(clockEntry.key, clockEntry.value);
      if (tombstoneEntry) s.settings.set(tombstoneEntry.key, tombstoneEntry.value);
      return delay({ deleted: true, reason: null } as ContactDeleteResult as unknown as T);
    }
    case "messages_list":
      return delay(
        s.messages
          .filter((m) => (args.contactId == null ? m.contactId == null && m.groupId == null : m.contactId === args.contactId))
          .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
          .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id) as unknown as T,
      );
    case "messages_list_by_group":
      return delay(
        s.messages
          .filter((m) => m.groupId === args.groupId)
          .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
          .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id) as unknown as T,
      );
    case "messages_list_page":
    case "messages_list_by_group_page": {
      const curEpoch = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      const expEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : "";
      if (expEpoch && expEpoch !== curEpoch) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次读取已中止");
      }
      const rawLimit = args.limit;
      let pageLimit = 200;
      if (rawLimit !== undefined && rawLimit !== null) {
        const n = Number(rawLimit);
        if (!Number.isFinite(n) || n < 0) throw new Error("无效的分页大小");
        pageLimit = Math.min(1000, Math.max(1, Math.floor(n)));
      }
      const parsePageId = (raw: unknown, label: string): number | null => {
        if (raw === undefined || raw === null) return null;
        if (typeof raw !== "number" || !Number.isSafeInteger(raw)) throw new Error(`无效的分页游标 ${label}`);
        return raw;
      };
      const afterId = parsePageId(args.afterId, "afterId");
      const requestedMaxId = parsePageId(args.maxId, "maxId");
      const effectiveMaxId =
        requestedMaxId ?? (s.messages.length === 0 ? 0 : Math.max(...s.messages.map((m) => m.id)));
      const isGroup = cmd === "messages_list_by_group_page";
      const cid = isGroup ? null : args.contactId == null ? null : Number(args.contactId);
      const gid = isGroup ? String(args.groupId ?? "") : null;
      if (
        (!isGroup && cid !== null && Number.isNaN(cid)) ||
        effectiveMaxId < 0 ||
        (afterId !== null && afterId >= effectiveMaxId)
      ) {
        return delay({ items: [], nextAfterId: null, hasMore: false, maxId: effectiveMaxId, workspaceEpoch: curEpoch } as unknown as T);
      }
      const matched = s.messages
        .filter((m) => {
          if (isGroup) return m.groupId === gid;
          return cid === null ? m.contactId == null && m.groupId == null : m.contactId === cid;
        })
        .filter((m) => (afterId === null || m.id > afterId) && m.id <= effectiveMaxId)
        .sort((a, b) => a.id - b.id);
      const hasMore = matched.length > pageLimit;
      const items = (hasMore ? matched.slice(0, pageLimit) : matched).map((m) => ({
        ...m,
        channel: m.channel ?? null,
        endpointId: m.endpointId ?? null,
      }));
      const nextAfterId = hasMore && items.length > 0 ? items[items.length - 1].id : null;
      return delay({ items, nextAfterId, hasMore, maxId: effectiveMaxId, workspaceEpoch: curEpoch } as unknown as T);
    }
    case "message_add":
    case "message_add_if_absent": {
      const raw = args.message as unknown as Message;
      if (args.requireOwnerExists === true) {
        if (raw.contactId != null && !s.contacts.some((c) => c.id === raw.contactId)) {
          throw new Error("目标联系人已不存在，已拒绝写入孤儿消息");
        }
        if (raw.groupId != null && !s.groups.some((g) => g.id === raw.groupId)) {
          throw new Error("目标群组已不存在，已拒绝写入孤儿消息");
        }
      }
      const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
      const addContract = validateMessageAddContract({
        direction: raw.direction,
        channel: raw.channel,
        status: raw.status,
        endpointId: raw.endpointId,
      });
      if (!addContract.ok) {
        throw new Error(addContract.message);
      }
      const normChannel = addContract.channel;
      const normEndpointId = addContract.endpointId;
      if (trimmedMsgId) {
        const existing = s.messages.find((x) => {
          if ((x.msgId ?? "").trim() !== trimmedMsgId) return false;
          if ((x.contactId ?? null) !== (raw.contactId ?? null)) return false;
          if ((x.groupId ?? null) !== (raw.groupId ?? null)) return false;
          if (x.direction !== raw.direction) return false;
          if (raw.groupId != null && raw.direction === "in") {
            return (x.senderFpr ?? "").toLowerCase() === (raw.senderFpr ?? "").toLowerCase();
          }
          return true;
        });
        if (existing) {
          const outMsg = { ...existing, channel: existing.channel ?? null, endpointId: existing.endpointId ?? null };
          return delay((cmd === "message_add_if_absent" ? { message: outMsg, inserted: false } : outMsg) as unknown as T);
        }
      }
      const m: Message = {
        ...raw,
        msgId: trimmedMsgId,
        channel: normChannel,
        endpointId: normEndpointId,
        id: Math.max(0, ...s.messages.map((x) => x.id)) + 1,
      };
      s.messages.push(m);
      const outMsg = { ...m };
      return delay((cmd === "message_add_if_absent" ? { message: outMsg, inserted: true } : outMsg) as unknown as T);
    }
    case "message_replace": {
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      // R6-10: 破坏性替换无条件强制要求活跃写会话令牌（不再因当前无活跃会话而放过）
      assertRequiredWriteSession(expectedSessionToken);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const curEpoch = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      if (expectedEpoch && expectedEpoch !== curEpoch) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，写入已拒绝");
      }
      const oldId = Number(args.oldId);
      const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
      const expectedSenderFpr =
        typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
      const allowedCheck = validateAllowedOldStatuses(args.allowedStatuses);
      if (!allowedCheck.ok) {
        throw new Error("无效的替换允许状态");
      }
      const allowedStatuses = allowedCheck.statuses;
      const raw = args.replacement as unknown as Message;
      if (raw.direction !== "out") {
        throw new Error("仅允许替换本机出站消息");
      }
      if (raw.status !== "sending" && raw.status !== "local") {
        throw new Error("替换目标状态仅允许 sending 或 local");
      }
      if (!expectedMsgId) {
        throw new Error("缺少原消息 msgId 校验条件");
      }
      if (!expectedSenderFpr) {
        throw new Error("缺少原消息发件人校验条件");
      }
      const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
      if (!trimmedMsgId) {
        throw new Error("替换消息缺少有效的 msgId");
      }
      if (trimmedMsgId === expectedMsgId) {
        throw new Error("替换消息不得复用原 msgId");
      }
      const normNewSender = typeof raw.senderFpr === "string" ? raw.senderFpr.trim().toLowerCase() : "";
      if (!normNewSender) {
        throw new Error("替换消息缺少发件人指纹");
      }
      const chCheck = normalizeMessageChannelStrict(raw.channel);
      if (!chCheck.ok) {
        return delay({ replaced: false, message: null, reason: chCheck.reason } as unknown as T);
      }
      const normNewChannel = chCheck.channel;
      const newEpCheck = normalizeMessageEndpointIdStrict(raw.endpointId);
      if (!newEpCheck.ok) {
        throw new Error(`无效的 endpointId 类型: ${typeof raw.endpointId}`);
      }
      const normNewEndpointId = newEpCheck.endpointId;
      if (normNewChannel !== "room" && normNewEndpointId !== null) {
        throw new Error("非独立房间消息不得携带 endpointId");
      }
      const pairCheck = validateReplacementChannelStatusPair(normNewChannel, raw.status);
      if (!pairCheck.ok) {
        return delay({ replaced: false, message: null, reason: pairCheck.reason } as unknown as T);
      }
      const idx = s.messages.findIndex((x) => x.id === oldId);
      if (idx < 0) return delay({ replaced: false, message: null, reason: "not_found" } as unknown as T);
      const existing = s.messages[idx];
      if (
        existing.direction !== "out" ||
        (existing.contactId ?? null) !== (raw.contactId ?? null) ||
        (existing.groupId ?? null) !== (raw.groupId ?? null)
      ) {
        return delay({ replaced: false, message: null, reason: "conv_mismatch" } as unknown as T);
      }
      if ((existing.msgId ?? "").trim() !== expectedMsgId) {
        return delay({ replaced: false, message: null, reason: "msg_id_mismatch" } as unknown as T);
      }
      if ((existing.msgId ?? "").trim() === trimmedMsgId) {
        return delay({ replaced: false, message: null, reason: "same_msg_id" } as unknown as T);
      }
      const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
      if (!existingSender) {
        return delay({ replaced: false, message: null, reason: "old_sender_missing" } as unknown as T);
      }
      if (existingSender !== expectedSenderFpr) {
        return delay({ replaced: false, message: null, reason: "sender_mismatch" } as unknown as T);
      }
      if (normNewSender !== existingSender) {
        return delay({ replaced: false, message: null, reason: "replacement_sender_mismatch" } as unknown as T);
      }
      if (!allowedStatuses.includes(existing.status)) {
        return delay({ replaced: false, message: null, reason: "status_mismatch" } as unknown as T);
      }
      const existingChannel =
        typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
      const existingEndpointId = normalizeMessageEndpointId(existing.endpointId);
      if (existingChannel !== null && normNewChannel !== existingChannel) {
        return delay({ replaced: false, message: null, reason: "channel_mismatch" } as unknown as T);
      }
      if (existingEndpointId !== null) {
        if (normNewChannel !== "room") {
          return delay({ replaced: false, message: null, reason: "channel_mismatch" } as unknown as T);
        }
        if (normNewEndpointId !== existingEndpointId) {
          return delay({ replaced: false, message: null, reason: "endpoint_mismatch" } as unknown as T);
        }
      }
      if (raw.contactId == null && raw.groupId == null) {
        return delay({ replaced: false, message: null, reason: "owner_missing" } as unknown as T);
      }
      if (raw.contactId != null && !s.contacts.some((c) => c.id === raw.contactId)) {
        return delay({ replaced: false, message: null, reason: "owner_missing" } as unknown as T);
      }
      if (raw.groupId != null && !s.groups.some((g) => g.id === raw.groupId)) {
        return delay({ replaced: false, message: null, reason: "owner_missing" } as unknown as T);
      }
      const dup = s.messages.find(
        (x) =>
          x.id !== oldId &&
          (x.msgId ?? "").trim() === trimmedMsgId &&
          (x.contactId ?? null) === (raw.contactId ?? null) &&
          (x.groupId ?? null) === (raw.groupId ?? null) &&
          x.direction === raw.direction,
      );
      if (dup) return delay({ replaced: false, message: null, reason: "duplicate_msg_id" } as unknown as T);
      // R6-7: 事务快照与确定性回滚映射（[REPLACE_ROLLED_BACK]）
      const snapshot = s.messages.slice();
      try {
        s.messages.splice(idx, 1);
        if (mockFailNextReplaceRollback) {
          const reason = mockFailNextReplaceRollback;
          mockFailNextReplaceRollback = null;
          throw new Error(reason);
        }
        const nextId = Math.max(oldId, ...s.messages.map((x) => x.id)) + 1;
        const saved: Message = {
          ...raw,
          msgId: trimmedMsgId,
          channel: normNewChannel,
          endpointId: normNewEndpointId,
          id: nextId,
        };
        s.messages.push(saved);
        return delay({ replaced: true, message: { ...saved }, reason: null } as unknown as T);
      } catch (err) {
        s.messages = snapshot;
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`${REPLACE_ROLLED_BACK_PREFIX} ${msg}`);
      }
    }
    case "message_set_status": {
      if (!isValidMessageStatus(args.status)) {
        throw new Error(`无效的消息状态: ${String(args.status)}`);
      }
      const target = s.messages.find((x) => x.id === args.id);
      const nextStatus = args.status;
      if (!target) {
        return delay({ updated: false, currentStatus: null, reason: "not_found" } as unknown as T);
      }
      if (target.direction === "out" && isOutgoingStatusDowngrade(target.status, nextStatus)) {
        return delay({ updated: false, currentStatus: target.status, reason: "monotonic_rejected" } as unknown as T);
      }
      target.status = nextStatus;
      return delay({ updated: true, currentStatus: nextStatus, reason: null } as unknown as T);
    }
    case "message_delete_conditional": {
      const expectedSessionToken =
        typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined;
      // R6-10: 破坏性条件删除无条件强制要求活跃写会话令牌
      assertRequiredWriteSession(expectedSessionToken);
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const curEpoch = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      if (expectedEpoch && expectedEpoch !== curEpoch) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，写入已拒绝");
      }
      const id = Number(args.id);
      const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
      const expectedSenderFpr =
        typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
      const allowedDelCheck = validateAllowedOldStatuses(args.allowedStatuses);
      if (!expectedMsgId) throw new Error("缺少原消息 msgId 校验条件");
      if (!expectedSenderFpr) throw new Error("缺少原消息发件人校验条件");
      if (!allowedDelCheck.ok) {
        throw new Error("无效的条件删除允许状态");
      }
      const allowedStatuses = allowedDelCheck.statuses;
      const expectedContactId =
        args.expectedContactId === null || args.expectedContactId === undefined ? null : Number(args.expectedContactId);
      const expectedGroupId =
        typeof args.expectedGroupId === "string" && args.expectedGroupId.trim() ? args.expectedGroupId : null;
      const expectedChCheck = normalizeMessageChannelStrict(args.expectedChannel);
      if (!expectedChCheck.ok) {
        return delay({ deleted: false, reason: expectedChCheck.reason } as unknown as T);
      }
      const expectedChannel = expectedChCheck.channel;
      const expectedEpCheck = normalizeMessageEndpointIdStrict(args.expectedEndpointId);
      if (!expectedEpCheck.ok) {
        throw new Error(`无效的 expectedEndpointId 类型: ${typeof args.expectedEndpointId}`);
      }
      const expectedEndpointId = expectedEpCheck.endpointId;
      const idx = s.messages.findIndex((x) => x.id === id);
      if (idx < 0) return delay({ deleted: false, reason: "not_found" } as unknown as T);
      const existing = s.messages[idx];
      if (
        existing.direction !== "out" ||
        (existing.contactId ?? null) !== expectedContactId ||
        (existing.groupId ?? null) !== expectedGroupId
      ) {
        return delay({ deleted: false, reason: "conv_mismatch" } as unknown as T);
      }
      if ((existing.msgId ?? "").trim() !== expectedMsgId) {
        return delay({ deleted: false, reason: "msg_id_mismatch" } as unknown as T);
      }
      const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
      if (!existingSender) return delay({ deleted: false, reason: "old_sender_missing" } as unknown as T);
      if (existingSender !== expectedSenderFpr) return delay({ deleted: false, reason: "sender_mismatch" } as unknown as T);
      if (!allowedStatuses.includes(existing.status)) return delay({ deleted: false, reason: "status_mismatch" } as unknown as T);
      const existingChannel =
        typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
      const existingEndpointId =
        typeof existing.endpointId === "string" && existing.endpointId.trim() ? existing.endpointId.trim() : null;
      if (existingChannel !== expectedChannel) return delay({ deleted: false, reason: "channel_mismatch" } as unknown as T);
      if (existingEndpointId !== expectedEndpointId) return delay({ deleted: false, reason: "endpoint_mismatch" } as unknown as T);
      s.messages.splice(idx, 1);
      return delay({ deleted: true, reason: null } as unknown as T);
    }
    case "groups_list":
      return delay(s.groups.map((g) => ({ ...g, membershipUnverified: Boolean(g.membershipUnverified) })) as unknown as T);
    case "group_upsert": {
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const curEpoch = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      if (expectedEpoch && expectedEpoch !== curEpoch) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，写入已拒绝");
      }
      const g: Group = { ...(args.group as unknown as Group), membershipUnverified: Boolean((args.group as Group)?.membershipUnverified) };
      const renameOnlyIfExists = args.renameOnlyIfExists === true;
      const expectedCurrentName = typeof args.expectedCurrentName === "string" ? args.expectedCurrentName : undefined;
      const i = s.groups.findIndex((x) => x.id === g.id);
      if (expectedCurrentName !== undefined) {
        if (i < 0) return delay({ ...g } as unknown as T);
        if (s.groups[i].name === expectedCurrentName) {
          s.groups[i] = { ...s.groups[i], name: g.name };
        }
        return delay({ ...s.groups[i] } as unknown as T);
      }
      if (renameOnlyIfExists && i >= 0) {
        s.groups[i] = { ...s.groups[i], name: g.name };
        return delay({ ...s.groups[i] } as unknown as T);
      }
      if (i >= 0) s.groups[i] = { ...g };
      else s.groups.push({ ...g });
      return delay({ ...g } as unknown as T);
    }
    case "group_delete": {
      const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
      const curEpoch = s.settings.get("workspace_epoch_v1") ?? "demo-1";
      if (expectedEpoch && expectedEpoch !== curEpoch) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，写入已拒绝");
      }
      const id = String(args.id ?? "");
      const hasOnlyIfEmpty =
        args.onlyIfEmptyCreatedAt !== undefined ||
        args.onlyIfEmptyCreator !== undefined ||
        args.onlyIfEmptyMaxMembers !== undefined;
      if (hasOnlyIfEmpty) {
        const expCreatedAt = typeof args.onlyIfEmptyCreatedAt === "number" ? args.onlyIfEmptyCreatedAt : null;
        const expCreator = typeof args.onlyIfEmptyCreator === "string" ? args.onlyIfEmptyCreator.trim().toLowerCase() : null;
        const expMaxMembers = typeof args.onlyIfEmptyMaxMembers === "number" ? args.onlyIfEmptyMaxMembers : null;
        if (expCreatedAt === null || !expCreator || expMaxMembers === null) {
          return delay(null as unknown as T);
        }
        const existing = s.groups.find((g) => g.id === id);
        if (!existing) return delay(null as unknown as T);
        const members = Array.isArray(existing.members) ? existing.members : [];
        const creatorMatches = (existing.creator ?? "").trim().toLowerCase() === expCreator;
        const membersMatch =
          members.length <= expMaxMembers &&
          members.every((m) => (m ?? "").trim().toLowerCase() === expCreator);
        if (existing.createdAt !== expCreatedAt || !creatorMatches || !membersMatch) {
          return delay(null as unknown as T);
        }
        if (s.messages.some((m) => m.groupId === id)) {
          return delay(null as unknown as T);
        }
        const tombstoneEntry = (args.tombstoneEntry as SettingEntry | null | undefined) ?? null;
        if (tombstoneEntry?.key) s.settings.set(tombstoneEntry.key, tombstoneEntry.value);
        s.groups = s.groups.filter((g) => g.id !== id);
        return delay(null as unknown as T);
      }
      const tombstoneEntry = (args.tombstoneEntry as SettingEntry | null | undefined) ?? null;
      if (tombstoneEntry?.key) s.settings.set(tombstoneEntry.key, tombstoneEntry.value);
      s.groups = s.groups.filter((g) => g.id !== id);
      s.messages = s.messages.filter((m) => m.groupId !== id);
      return delay(null as unknown as T);
    }
    case "message_exists_by_msg_id":
      return delay(s.messages.some((m) => m.msgId === args.msgId) as unknown as T);
    case "partial_list":
      return delay(s.partials.map((p) => ({ ...p })) as unknown as T);
    case "partial_upsert": {
      const p = args.partial as unknown as PartialMessage;
      const i = s.partials.findIndex((x) => x.msgId === p.msgId);
      if (i >= 0) s.partials[i] = { ...p };
      else s.partials.push({ ...p });
      return delay(null as unknown as T);
    }
    case "partial_delete":
      s.partials = s.partials.filter((p) => p.msgId !== args.msgId);
      return delay(null as unknown as T);
    case "settings_get":
      return delay((s.settings.get(args.key as string) ?? null) as unknown as T);
    case "settings_set":
      s.settings.set(args.key as string, args.value as string);
      return delay(null as unknown as T);
    case "wipe_all":
      s.identity = null;
      s.contacts = [];
      s.groups = [];
      s.messages = [];
      s.partials = [];
      s.settings.clear();
      return delay(null as unknown as T);
    case "write_text_file":
      return delay(null as unknown as T);
    default:
      return delay(null as unknown as T);
  }
}
