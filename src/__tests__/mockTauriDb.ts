// 内存版 Tauri Invoke 替身（与 src-tauri/src/db.rs、lib.rs 及 src/lib/webDb.ts 全部命令语义保持严格一致）
import { assertActiveWriteSession } from "../lib/sessionFence";
import {
  protectKeyringWebCrypto,
  unprotectKeyringDetailedWebCrypto,
  validatePqKeyringStructure,
} from "../lib/bundle";
import { FAILED_UNLOCK_COUNT_KEY, FAILED_WIPE_LIMIT_KEY, parseFailedWipeLimit } from "../lib/wipeProtection";
import type {
  AttachmentVerifiedMeta,
  Contact,
  Group,
  Identity,
  Message,
  PartialMessage,
  PersistedFileTransfer,
  SettingEntry,
} from "../lib/types";

export interface MockTauriDb {
  identity: Identity | null;
  workspaceEpoch: string;
  contacts: Contact[];
  groups: Group[];
  messages: Message[];
  partials: PartialMessage[];
  fileTransfers: Map<string, PersistedFileTransfer>;
  settings: Map<string, string>;
  attChunks: Map<string, Uint8Array>;
  attFiles: Map<string, Uint8Array>;
  attVerified: Set<string>;
  /** 显式未校验标记（与 db.rs `<fid>.unverified` / webDb `verified: false` 对齐；既不在 attVerified 也不在 attUnverified 表示旧版 v26.12.15 存量附件） */
  attUnverified: Set<string>;
  attMeta: Map<string, AttachmentVerifiedMeta>;
  nextContactId: number;
  nextMsgId: number;
  failNextIdentityGate?: Error | null;
}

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

export function createMockTauriDb(): {
  db: MockTauriDb;
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
  reset: () => void;
} {
  const db: MockTauriDb = {
    identity: null,
    workspaceEpoch: "",
    contacts: [],
    groups: [],
    messages: [],
    partials: [],
    fileTransfers: new Map(),
    settings: new Map(),
    attChunks: new Map(),
    attFiles: new Map(),
    attVerified: new Set(),
    attUnverified: new Set(),
    attMeta: new Map(),
    nextContactId: 1,
    nextMsgId: 1,
    failNextIdentityGate: null,
  };

  let epochSeq = 0;
  const nextEpoch = () => `ep-${++epochSeq}-${Date.now()}`;

  const ensureEpochMatches = (expected: unknown, requireNonEmpty = false) => {
    const exp = typeof expected === "string" ? expected.trim() : "";
    if (exp === "__EMPTY__") {
      if (db.identity !== null) {
        throw new Error("身份状态已在其他会话中发生变更，已中止空工作区清理重试");
      }
      return;
    }
    if (requireNonEmpty && !exp) {
      throw new Error("缺少有效的工作区代次（expectedEpoch）");
    }
    if (exp && exp !== db.workspaceEpoch) {
      throw new Error("工作区代次已变化，已拒绝过期写入");
    }
  };

  const reset = () => {
    db.identity = null;
    db.workspaceEpoch = "";
    db.contacts = [];
    db.groups = [];
    db.messages = [];
    db.partials = [];
    db.fileTransfers.clear();
    db.settings.clear();
    db.attChunks.clear();
    db.attFiles.clear();
    db.attVerified.clear();
    db.attUnverified.clear();
    db.attMeta.clear();
    db.nextContactId = 1;
    db.nextMsgId = 1;
    db.failNextIdentityGate = null;
  };

  const invoke = async (cmd: string, args: Record<string, unknown> = {}): Promise<unknown> => {
    switch (cmd) {
      case "identity_gate_status": {
        if (db.failNextIdentityGate) {
          const e = db.failNextIdentityGate;
          db.failNextIdentityGate = null;
          throw e;
        }
        if (db.identity && !db.workspaceEpoch) {
          db.workspaceEpoch = nextEpoch();
          db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        }
        return {
          exists: db.identity !== null,
          hasPassphrase: Boolean(db.identity?.hasPassphrase),
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "identity_get":
        return db.identity ? { ...db.identity } : null;
      case "identity_save": {
        ensureEpochMatches(args.expectedEpoch, false);
        const incoming = args.identity as Identity;
        if (db.identity && db.identity.fingerprint.toLowerCase() !== incoming.fingerprint.toLowerCase()) {
          throw new Error("本机已存在其他身份，拒绝覆盖不同密钥环（请先显式清空原数据）");
        }
        if (db.identity?.pqKeys && !incoming.pqKeys) {
          throw new Error("拒绝将已存在的抗量子密钥环覆盖为空");
        }
        db.identity = { ...incoming };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { ...db.identity };
      }
      case "identity_create_if_empty": {
        if (db.identity !== null) {
          throw new Error("本机已存在身份，已拒绝覆盖创建");
        }
        db.identity = { ...(args.identity as Identity) };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { identity: { ...db.identity }, workspaceEpoch: db.workspaceEpoch };
      }
      case "identity_update_guarded": {
        if (!db.identity) throw new Error("身份不存在");
        ensureEpochMatches(args.expectedEpoch, true);
        const incoming = args.identity as Identity;
        if (db.identity.fingerprint.toLowerCase() !== incoming.fingerprint.toLowerCase()) {
          throw new Error("拒绝以不同指纹覆盖既有身份");
        }
        if (db.identity.pqKeys && !incoming.pqKeys) {
          throw new Error("拒绝将已存在的抗量子密钥环覆盖为空");
        }
        db.identity = { ...incoming };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { identity: { ...db.identity }, workspaceEpoch: db.workspaceEpoch };
      }
      case "restore_full_backup_atomic": {
        if (db.identity !== null) {
          throw new Error("本机已存在身份，拒绝覆盖恢复备份");
        }
        const identity = args.identity as Identity;
        const contacts = (args.contacts as Contact[]) ?? [];
        const groups = (args.groups as Group[]) ?? [];
        // NEW-P2-01: 对齐 db.ts / webDb.ts / db.rs 参数名 settingsEntries（同时向后兼容 settings）
        const settingsEntries = Array.isArray(args.settingsEntries)
          ? (args.settingsEntries as SettingEntry[])
          : Array.isArray(args.settings)
            ? (args.settings as SettingEntry[])
            : [];
        const savedContacts: Contact[] = [];
        for (const c of contacts) {
          const added = { ...c, id: db.nextContactId++ };
          db.contacts.push(added);
          savedContacts.push({ ...added });
        }
        const savedGroups: Group[] = [];
        for (const g of groups) {
          const copy = { ...g };
          db.groups = [...db.groups.filter((x) => x.id !== copy.id), copy];
          savedGroups.push({ ...copy });
        }
        for (const s of settingsEntries) {
          db.settings.set(s.key, s.value);
        }
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, "0");
        db.identity = { ...identity };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return {
          identity: { ...db.identity },
          workspaceEpoch: db.workspaceEpoch,
          contacts: savedContacts,
          groups: savedGroups,
        };
      }
      case "failed_unlock_increment": {
        ensureEpochMatches(args.expectedEpoch, false);
        const cur = Number.parseInt(db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0", 10) || 0;
        const dbLimit = parseFailedWipeLimit(db.settings.get(FAILED_WIPE_LIMIT_KEY) ?? null);
        const next = cur + 1;
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, String(next));
        return {
          count: next,
          reachedLimit: dbLimit > 0 && next >= dbLimit,
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "failed_unlock_reset": {
        ensureEpochMatches(args.expectedEpoch, false);
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, "0");
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { workspaceEpoch: db.workspaceEpoch };
      }
      case "contacts_list":
        return db.contacts.map((c) => ({ ...c }));
      case "contact_add": {
        const c = { ...(args.contact as Contact), id: db.nextContactId++ };
        db.contacts.push(c);
        return { ...c };
      }
      case "contact_update": {
        const c = args.contact as Contact;
        db.contacts = db.contacts.map((x) => (x.id === c.id ? { ...c } : x));
        return { ...c };
      }
      case "contact_delete":
        db.contacts = db.contacts.filter((x) => x.id !== args.id);
        db.messages = db.messages.filter((m) => m.contactId !== args.id);
        return null;
      case "messages_list": {
        const cid = args.contactId as number | null | undefined;
        return db.messages
          .filter((m) => (cid == null ? m.contactId == null && m.groupId == null : m.contactId === cid))
          .map((m) => ({ ...m }));
      }
      case "messages_list_by_group":
        return db.messages.filter((m) => m.groupId === args.groupId).map((m) => ({ ...m }));
      case "message_add": {
        const m = { ...(args.message as Message), id: db.nextMsgId++ };
        db.messages.push(m);
        return { ...m };
      }
      case "message_delete":
        db.messages = db.messages.filter((m) => m.id !== args.id);
        return null;
      case "message_set_status": {
        const m = db.messages.find((x) => x.id === args.id);
        if (m) m.status = args.status as Message["status"];
        return null;
      }
      case "message_update_body": {
        ensureEpochMatches(args.expectedEpoch, false);
        const m = db.messages.find((x) => x.id === args.id);
        if (m) m.body = String(args.body ?? "");
        return null;
      }
      case "message_exists_by_msg_id":
        return db.messages.some((m) => m.msgId === args.msgId);
      case "groups_list":
        return db.groups.map((g) => ({ ...g }));
      case "group_upsert": {
        const g = args.group as Group;
        db.groups = [...db.groups.filter((x) => x.id !== g.id), { ...g }];
        return { ...g };
      }
      case "group_delete":
        db.groups = db.groups.filter((x) => x.id !== args.id);
        db.messages = db.messages.filter((m) => m.groupId !== args.id);
        return null;
      case "partial_list":
        return db.partials.map((p) => ({ ...p }));
      case "partial_upsert": {
        const p = args.partial as PartialMessage;
        db.partials = [...db.partials.filter((x) => x.msgId !== p.msgId), { ...p }];
        return null;
      }
      case "partial_delete":
        db.partials = db.partials.filter((x) => x.msgId !== args.msgId);
        return null;
      case "file_transfer_list":
        return [...db.fileTransfers.values()].map((t) => ({ ...t }));
      case "file_transfer_upsert": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const t = args.transfer as PersistedFileTransfer;
        db.fileTransfers.set(t.storageId, { ...t });
        return null;
      }
      case "file_transfer_delete":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.fileTransfers.delete(String(args.storageId));
        return null;
      case "settings_get":
        return db.settings.get(String(args.key)) ?? null;
      case "settings_set":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.settings.set(String(args.key), String(args.value));
        return null;
      case "settings_batch_set_guarded": {
        ensureEpochMatches(args.expectedEpoch, true);
        const entries = (args.entries as SettingEntry[]) ?? [];
        for (const e of entries) {
          db.settings.set(e.key, e.value);
        }
        if (args.advanceEpoch !== false) {
          db.workspaceEpoch = nextEpoch();
          db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        }
        return { workspaceEpoch: db.workspaceEpoch };
      }
      case "wipe_all":
      case "secure_shred_all":
        ensureEpochMatches(args.expectedEpoch, false);
        reset();
        return null;
      case "attachment_put_chunk":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.attChunks.set(`${args.fileId}:${args.index}`, b64ToU8(String(args.dataB64 ?? "")));
        return null;
      case "attachment_assemble": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        const total = Number(args.totalChunks);
        const parts: Uint8Array[] = [];
        let sum = 0;
        let missing = false;
        for (let i = 0; i < total; i++) {
          const p = db.attChunks.get(`${fid}:${i}`);
          if (!p) {
            missing = true;
            break;
          }
          parts.push(p);
          sum += p.byteLength;
        }
        if (missing) {
          const existing = db.attFiles.get(fid);
          if (existing && (db.attUnverified.has(fid) || db.attVerified.has(fid))) {
            db.attVerified.delete(fid);
            db.attMeta.delete(fid);
            db.attUnverified.add(fid);
            return existing.byteLength;
          }
          throw new Error("缺少附件分片");
        }
        const merged = new Uint8Array(sum);
        let off = 0;
        for (let i = 0; i < total; i++) {
          merged.set(parts[i], off);
          off += parts[i].byteLength;
          db.attChunks.delete(`${fid}:${i}`);
        }
        db.attFiles.set(fid, merged);
        db.attVerified.delete(fid);
        db.attMeta.delete(fid);
        db.attUnverified.add(fid);
        return sum;
      }
      case "attachment_mark_verified": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        if (db.attFiles.has(fid)) {
          db.attUnverified.delete(fid);
          db.attVerified.add(fid);
          if (args.meta && typeof args.meta === "object") {
            db.attMeta.set(fid, { ...(args.meta as AttachmentVerifiedMeta) });
          }
        }
        return null;
      }
      case "attachment_cleanup_unverified": {
        ensureEpochMatches(args.expectedEpoch, false);
        const keep = new Set<string>(
          Array.isArray(args.keepStorageIds) ? (args.keepStorageIds as string[]) : [],
        );
        let removed = 0;
        // NEW-P0-01: 仅清理显式标记为未校验的组装临时文件，绝不删除既无 verified 也无 unverified 的旧版 v26.12.15 存量附件
        for (const fid of [...db.attFiles.keys()]) {
          if (db.attUnverified.has(fid) && !db.attVerified.has(fid) && !keep.has(fid)) {
            db.attFiles.delete(fid);
            db.attUnverified.delete(fid);
            db.attMeta.delete(fid);
            removed += 1;
          }
        }
        for (const key of [...db.attChunks.keys()]) {
          const fid = key.split(":")[0];
          if (!keep.has(fid)) {
            db.attChunks.delete(key);
            removed += 1;
          }
        }
        return removed;
      }
      case "attachment_info": {
        const fid = String(args.fileId);
        const buf = db.attFiles.get(fid);
        if (!buf) {
          return { exists: false, size: 0, verified: false };
        }
        const isVerified = db.attVerified.has(fid);
        const isUnverified = db.attUnverified.has(fid);
        const isLegacy = !isVerified && !isUnverified;
        const meta = db.attMeta.get(fid);
        return {
          exists: true,
          size: buf.byteLength,
          verified: isVerified || isLegacy,
          legacy: isLegacy,
          format: meta?.format ?? (isLegacy ? "plain" : undefined),
          plainSize: meta?.plainSize,
          sha256: meta?.sha256,
          totalChunks: meta?.totalChunks,
        };
      }
      case "attachment_read_chunk": {
        const buf = db.attFiles.get(String(args.fileId));
        if (!buf) throw new Error("not found");
        const off = Number(args.offset ?? 0);
        const len = Number(args.length ?? 262144);
        const slice = buf.subarray(off, Math.min(buf.byteLength, off + len));
        return { dataB64: u8ToB64(slice), totalSize: buf.byteLength, eof: off + slice.byteLength >= buf.byteLength };
      }
      case "attachment_delete": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        db.attFiles.delete(fid);
        db.attVerified.delete(fid);
        db.attUnverified.delete(fid);
        db.attMeta.delete(fid);
        for (const key of [...db.attChunks.keys()]) {
          if (key.startsWith(`${fid}:`)) db.attChunks.delete(key);
        }
        return null;
      }
      case "core_protect_keyring": {
        const keyringJson = String(args.keyringJson ?? "");
        const passphrase = String(args.passphrase ?? "");
        const parsed = validatePqKeyringStructure(JSON.parse(keyringJson));
        return protectKeyringWebCrypto(parsed, passphrase);
      }
      case "core_unprotect_keyring": {
        const stored = String(args.stored ?? "");
        const passphrase = String(args.passphrase ?? "");
        return unprotectKeyringDetailedWebCrypto(stored, passphrase);
      }
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  };

  return { db, invoke, reset };
}
