// 存储抽象层：
// - Tauri 桌面/移动应用：直接走 Rust SQLite（invoke）
// - Web / PWA / 鸿蒙浏览器：默认走持久化 IndexedDB（webDb），首次启动空白走创建/导入身份
// - 演示数据 mock.ts 仅允许在开发模式显式带 ?demo=1 访问，生产包完全 tree-shake 移除，绝不包含共享演示私钥
import { invoke } from "@tauri-apps/api/core";
import { assertActiveWriteSession } from "./sessionFence";
import { webDbInvoke } from "./webDb";
import type {
  AttachmentInfo,
  AttachmentVerifiedMeta,
  Contact,
  FailedUnlockResult,
  Group,
  Identity,
  IdentityGateStatus,
  IdentityGuardResult,
  Message,
  PartialMessage,
  PersistedFileTransfer,
  SettingEntry,
  SettingsGuardResult,
} from "./types";

export function inTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** 仅本地开发且 URL 显式带 ?demo=1 时进入隔离演示模式；生产构建恒为 false */
export function isDemoMode(): boolean {
  if (!import.meta.env.DEV) return false;
  if (typeof window === "undefined") return false;
  try {
    return new URLSearchParams(window.location.search).get("demo") === "1";
  } catch {
    return false;
  }
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (args && typeof args.expectedSessionToken === "number") {
    assertActiveWriteSession(args.expectedSessionToken);
  }
  if (inTauri()) {
    if (args && "expectedSessionToken" in args) {
      const { expectedSessionToken: _ignored, ...nativeArgs } = args;
      return invoke<T>(cmd, nativeArgs);
    }
    return invoke<T>(cmd, args);
  }
  if (import.meta.env.DEV && isDemoMode()) {
    const { mockInvoke } = await import("./mock");
    return mockInvoke<T>(cmd, args);
  }
  try {
    // Vitest（vi.mock("@tauri-apps/api/core")）或测试替身环境直接走 invoke
    return await invoke<T>(cmd, args);
  } catch (err) {
    // 非 Tauri 浏览器 / PWA / 鸿蒙 WebView：使用持久化 IndexedDB
    if (typeof indexedDB !== "undefined") {
      return webDbInvoke<T>(cmd, args);
    }
    throw err;
  }
}

export const tauri = {
  identityGateStatus: () => call<IdentityGateStatus>("identity_gate_status"),
  identityGet: () => call<Identity | null>("identity_get"),
  identitySave: (identity: Identity, expectedEpoch?: string) =>
    call<Identity>("identity_save", expectedEpoch !== undefined ? { identity, expectedEpoch } : { identity }),
  identityCreateIfEmpty: (identity: Identity) => call<IdentityGuardResult>("identity_create_if_empty", { identity }),
  identityUpdateGuarded: (identity: Identity, expectedEpoch: string) =>
    call<IdentityGuardResult>("identity_update_guarded", { identity, expectedEpoch }),
  restoreFullBackupAtomic: (identity: Identity, settingsEntries: SettingEntry[]) =>
    call<IdentityGuardResult>("restore_full_backup_atomic", { identity, settingsEntries }),
  failedUnlockIncrement: (limit: number, expectedEpoch?: string) =>
    call<FailedUnlockResult>(
      "failed_unlock_increment",
      expectedEpoch !== undefined ? { limit, expectedEpoch } : { limit },
    ),
  failedUnlockReset: (expectedEpoch?: string) =>
    call<SettingsGuardResult>("failed_unlock_reset", expectedEpoch !== undefined ? { expectedEpoch } : {}),

  contactsList: () => call<Contact[]>("contacts_list"),
  contactAdd: (contact: Omit<Contact, "id">) => call<Contact>("contact_add", { contact: { id: 0, ...contact } }),
  contactUpdate: (contact: Contact) => call<Contact>("contact_update", { contact }),
  contactDelete: (id: number) => call<void>("contact_delete", { id }),

  messagesList: (contactId: number | null) => call<Message[]>("messages_list", { contactId }),
  messagesListByGroup: (groupId: string) => call<Message[]>("messages_list_by_group", { groupId }),
  messageAdd: (message: Omit<Message, "id">) => call<Message>("message_add", { message: { id: 0, ...message } }),
  messageSetStatus: (id: number, status: Message["status"]) => call<void>("message_set_status", { id, status }),
  messageUpdateBody: (id: number, body: string, expectedEpoch?: string) =>
    call<void>(
      "message_update_body",
      expectedEpoch !== undefined ? { id, body, expectedEpoch } : { id, body },
    ),
  messageDelete: (id: number) => call<void>("message_delete", { id }),
  messageExists: (msgId: string, senderFpr?: string | null, groupId?: string | null) =>
    call<boolean>("message_exists_by_msg_id", {
      msgId,
      ...(senderFpr ? { senderFpr } : {}),
      ...(groupId ? { groupId } : {}),
    }),

  groupsList: () => call<Group[]>("groups_list"),
  groupUpsert: (group: Group) => call<Group>("group_upsert", { group }),
  groupDelete: (id: string) => call<void>("group_delete", { id }),

  partialList: () => call<PartialMessage[]>("partial_list"),
  partialUpsert: (partial: PartialMessage) => call<void>("partial_upsert", { partial }),
  partialDelete: (msgId: string) => call<void>("partial_delete", { msgId }),

  fileTransferList: () => call<PersistedFileTransfer[]>("file_transfer_list"),
  fileTransferUpsert: (transfer: PersistedFileTransfer, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("file_transfer_upsert", {
      transfer,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  fileTransferDelete: (storageId: string, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("file_transfer_delete", {
      storageId,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),

  settingsGet: (key: string) => call<string | null>("settings_get", { key }),
  settingsSet: (key: string, value: string, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("settings_set", {
      key,
      value,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  settingsBatchSetGuarded: (entries: SettingEntry[], expectedEpoch: string, advanceEpoch = false) =>
    call<SettingsGuardResult>("settings_batch_set_guarded", { entries, expectedEpoch, advanceEpoch }),

  wipeAll: (expectedEpoch?: string) =>
    call<void>("wipe_all", expectedEpoch !== undefined ? { expectedEpoch } : {}),
  secureShredAll: (expectedEpoch?: string) =>
    call<void>("secure_shred_all", expectedEpoch !== undefined ? { expectedEpoch } : {}),
  writeTextFile: (path: string, contents: string) => call<void>("write_text_file", { path, contents }),

  exportStreamOpen: (destPath: string) => call<number>("export_stream_open", { destPath }),
  exportStreamWrite: (handleId: number, dataB64: string) => call<number>("export_stream_write", { handleId, dataB64 }),
  exportStreamFinish: (handleId: number, expectedBytes?: number) =>
    call<number>("export_stream_finish", { handleId, expectedBytes: expectedBytes ?? null }),
  exportStreamAbort: (handleId: number) => call<void>("export_stream_abort", { handleId }),

  attachmentPutChunk: (
    fileId: string,
    index: number,
    dataB64: string,
    expectedEpoch?: string,
    expectedSessionToken?: number,
  ) =>
    call<void>("attachment_put_chunk", {
      fileId,
      index,
      dataB64,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  attachmentAssemble: (fileId: string, totalChunks: number, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<number>("attachment_assemble", {
      fileId,
      totalChunks,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  attachmentMarkVerified: (
    fileId: string,
    meta?: AttachmentVerifiedMeta,
    expectedEpoch?: string,
    expectedSessionToken?: number,
  ) =>
    call<void>("attachment_mark_verified", {
      fileId,
      ...(meta ? { meta } : {}),
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  attachmentCleanupUnverified: (keepStorageIds: string[], expectedEpoch?: string) =>
    call<number>("attachment_cleanup_unverified", {
      keepStorageIds,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
    }),
  attachmentInfo: (fileId: string) => call<AttachmentInfo>("attachment_info", { fileId }),
  attachmentReadChunk: (fileId: string, offset: number, length: number) =>
    call<{ dataB64: string; totalSize: number; eof: boolean }>("attachment_read_chunk", { fileId, offset, length }),
  attachmentSaveToPath: (fileId: string, destPath: string) =>
    call<number>("attachment_save_to_path", { fileId, destPath }),
  attachmentDelete: (fileId: string, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("attachment_delete", {
      fileId,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
};
