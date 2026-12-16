// 内存版 Tauri Invoke 替身（与 src-tauri/src/db.rs & lib.rs 全部命令语义保持严格一致）
import type {
  Contact,
  Group,
  Identity,
  Message,
  PartialMessage,
  PersistedFileTransfer,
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
    nextContactId: 1,
    nextMsgId: 1,
    failNextIdentityGate: null,
  };

  let epochSeq = 0;
  const nextEpoch = () => `ep-${++epochSeq}-${Date.now()}`;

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
        return {
          exists: db.identity !== null,
          hasPassphrase: Boolean(db.identity?.hasPassphrase),
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "identity_get":
        return db.identity ? { ...db.identity } : null;
      case "identity_save": {
        db.identity = { ...(args.identity as Identity) };
        if (!db.workspaceEpoch) {
          db.workspaceEpoch = nextEpoch();
          db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        }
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
        const expected = args.expectedEpoch as string | null | undefined;
        if (expected && db.workspaceEpoch && expected !== db.workspaceEpoch) {
          throw new Error("身份代次已变化，已拒绝过期写入");
        }
        const incoming = args.identity as Identity;
        if (db.identity.pqKeys && !incoming.pqKeys) {
          throw new Error("拒绝将已存在的抗量子密钥环覆盖为空");
        }
        db.identity = { ...incoming };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { identity: { ...db.identity }, workspaceEpoch: db.workspaceEpoch };
      }
      case "failed_unlock_increment": {
        const cur = Number.parseInt(db.settings.get("failed_unlock_count_v1") ?? "0", 10) || 0;
        const limit = Number(args.limit ?? 0) || 0;
        const next = cur + 1;
        db.settings.set("failed_unlock_count_v1", String(next));
        return { count: next, reachedLimit: limit > 0 && next >= limit };
      }
      case "failed_unlock_reset": {
        db.settings.set("failed_unlock_count_v1", "0");
        return null;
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
        const t = args.transfer as PersistedFileTransfer;
        db.fileTransfers.set(t.storageId, { ...t });
        return null;
      }
      case "file_transfer_delete":
        db.fileTransfers.delete(String(args.storageId));
        return null;
      case "settings_get":
        return db.settings.get(String(args.key)) ?? null;
      case "settings_set":
        db.settings.set(String(args.key), String(args.value));
        return null;
      case "wipe_all":
      case "secure_shred_all":
        reset();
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
        for (let i = 0; i < total; i++) {
          merged.set(parts[i], off);
          off += parts[i].byteLength;
          db.attChunks.delete(`${fid}:${i}`);
        }
        db.attFiles.set(fid, merged);
        db.attVerified.delete(fid);
        return sum;
      }
      case "attachment_mark_verified": {
        const fid = String(args.fileId);
        if (db.attFiles.has(fid)) db.attVerified.add(fid);
        return null;
      }
      case "attachment_cleanup_unverified": {
        const keep = new Set<string>(
          Array.isArray(args.keepStorageIds) ? (args.keepStorageIds as string[]) : [],
        );
        let removed = 0;
        for (const fid of [...db.attFiles.keys()]) {
          if (!db.attVerified.has(fid) && !keep.has(fid)) {
            db.attFiles.delete(fid);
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
        return buf
          ? { exists: true, size: buf.byteLength, verified: db.attVerified.has(fid) }
          : { exists: false, size: 0, verified: false };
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
        const fid = String(args.fileId);
        db.attFiles.delete(fid);
        db.attVerified.delete(fid);
        for (const key of [...db.attChunks.keys()]) {
          if (key.startsWith(`${fid}:`)) db.attChunks.delete(key);
        }
        return null;
      }
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  };

  return { db, invoke, reset };
}
