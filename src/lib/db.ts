// 存储抽象层：
// - Tauri 桌面/移动应用：直接走 Rust SQLite（invoke）
// - Web / PWA / 鸿蒙浏览器：默认走持久化 IndexedDB（webDb），首次启动空白走创建/导入身份
// - 演示数据 mock.ts 仅允许在开发模式显式带 ?demo=1 访问，生产包完全 tree-shake 移除，绝不包含共享演示私钥
import { invoke } from "@tauri-apps/api/core";
import {
  getNativeSessionBinding,
  hasNativeCoreBridge,
  lockIdentity as lockPgpSession,
  lockIdentityAsync as lockPgpSessionAsync,
  syncNativeFloorFromReset,
} from "./pgp";
import { assertActiveWriteSession, assertRequiredWriteSession } from "./sessionFence";
import { webDbInvoke } from "./webDb";
import type {
  AttachmentInfo,
  AttachmentVerifiedMeta,
  Contact,
  ContactDeleteResult,
  FailedUnlockResult,
  Group,
  Identity,
  IdentityGateStatus,
  IdentityGuardResult,
  Message,
  MessageDeleteResult,
  MessageInsertResult,
  MessageReplaceResult,
  MessageStatusUpdateResult,
  PartialMessage,
  PersistedFileTransfer,
  ProfileDeleteResult,
  ProfileRegistrySnapshot,
  ProfileSummary,
  ProfileSwitchResult,
  ReplacementContactInput,
  SecurityPosture,
  SettingEntry,
  SettingsGuardResult,
  UpdateDownloadResult,
} from "./types";

export interface MessagePageOptions {
  /** 上一页返回的 nextAfterId；首页省略或传 null */
  afterId?: number | null;
  /** 快照高水位 id；首页省略或传 null，续页传入首页返回的 maxId */
  maxId?: number | null;
  /** 每页上限，默认 200，钳制到 [1, 1000] */
  limit?: number;
  /** 可选代次守卫（续页建议传首页返回的 workspaceEpoch） */
  expectedEpoch?: string;
  /** 可选活跃写会话令牌（Web/JS 锁屏或切身份栅栏；Tauri 路径会转成 rendererId + lockGen） */
  expectedSessionToken?: number;
}

export interface MessagePageResult {
  items: Message[];
  /** 下一页游标（仅 hasMore 为 true 时非 null，严格大于本页上一游标） */
  nextAfterId: number | null;
  hasMore: boolean;
  /** 本次快照高水位 id（首页捕获后原样透传给后续页） */
  maxId: number;
  /** 当前库工作区代次（用于跨页校验防切身份/解锁/抹除串读） */
  workspaceEpoch: string;
}

function buildMessagePageArgs(
  scope: { contactId: number | null } | { groupId: string },
  opts?: MessagePageOptions,
): Record<string, unknown> {
  return {
    ...scope,
    ...(opts?.afterId !== undefined ? { afterId: opts.afterId } : {}),
    ...(opts?.maxId !== undefined ? { maxId: opts.maxId } : {}),
    ...(opts?.limit !== undefined ? { limit: opts.limit } : {}),
    ...(opts?.expectedEpoch !== undefined ? { expectedEpoch: opts.expectedEpoch } : {}),
    ...(opts?.expectedSessionToken !== undefined ? { expectedSessionToken: opts.expectedSessionToken } : {}),
  };
}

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
      const binding = getNativeSessionBinding();
      if (binding && nativeArgs.rendererId === undefined && nativeArgs.lockGen === undefined) {
        return invoke<T>(cmd, {
          ...nativeArgs,
          rendererId: binding.rendererId,
          lockGen: binding.lockGen,
        });
      }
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

async function runResetCommand(cmd: "wipe_all" | "secure_shred_all", expectedEpoch?: string): Promise<void> {
  try {
    const res = await call<unknown>(cmd, expectedEpoch !== undefined ? { expectedEpoch } : {});
    if (res && typeof res === "object" && !Array.isArray(res)) {
      const obj = res as Record<string, unknown>;
      if (
        typeof obj.floor === "number" &&
        Number.isSafeInteger(obj.floor) &&
        obj.floor > 0 &&
        typeof obj.sessionRev === "number" &&
        Number.isSafeInteger(obj.sessionRev) &&
        obj.sessionRev >= 0
      ) {
        const pqRev =
          typeof obj.pqSessionRev === "number" && Number.isSafeInteger(obj.pqSessionRev) && obj.pqSessionRev > 0
            ? obj.pqSessionRev
            : undefined;
        if (hasNativeCoreBridge() && (pqRev === undefined || Object.keys(obj).length !== 3)) {
          throw new Error("原生重置响应的会话修订号或字段无效");
        }
        syncNativeFloorFromReset(obj.floor, obj.sessionRev, pqRev);
        return;
      }
    }
    if (hasNativeCoreBridge()) throw new Error("原生重置响应缺少会话信息");
    if (typeof res === "number" && Number.isSafeInteger(res) && res > 0) {
      syncNativeFloorFromReset(res);
    } else {
      lockPgpSession();
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const partialMatch = /PARTIAL_CLEANUP_AFTER_PGP_LOCK\(floor=(\d+),rev=(\d+)(?:,pq_rev=(\d+))?\)/.exec(msg);
    if (partialMatch) {
      syncNativeFloorFromReset(
        Number(partialMatch[1]),
        Number(partialMatch[2]),
        partialMatch[3] !== undefined ? Number(partialMatch[3]) : undefined,
      );
    } else if (!/会话中发生变更|epoch/i.test(msg)) {
      await lockPgpSessionAsync().catch(() => {});
    }
    throw err;
  }
}

export const tauri = {
  profileList: () => call<ProfileRegistrySnapshot>("profile_list"),
  profileCreate: (label?: string) => call<ProfileSummary>("profile_create", label !== undefined ? { label } : {}),
  profileSwitch: (profileId: string, rendererId: string) =>
    call<ProfileSwitchResult>("profile_switch", { profileId, rendererId }),
  profileUpdateMeta: (profileId: string, opts?: { label?: string; fingerprintPrefix?: string }) =>
    call<ProfileSummary>("profile_update_meta", {
      profileId,
      ...(opts?.label !== undefined ? { label: opts.label } : {}),
      ...(opts?.fingerprintPrefix !== undefined ? { fingerprintPrefix: opts.fingerprintPrefix } : {}),
    }),
  profileDelete: (profileId: string, rendererId: string) =>
    call<ProfileDeleteResult>("profile_delete", { profileId, rendererId }),
  securityPosture: () => call<SecurityPosture>("security_posture"),

  identityGateStatus: () => call<IdentityGateStatus>("identity_gate_status"),
  identityGet: () => call<Identity | null>("identity_get"),
  identitySave: (identity: Identity, expectedEpoch?: string) =>
    call<Identity>("identity_save", expectedEpoch !== undefined ? { identity, expectedEpoch } : { identity }),
  identityCreateIfEmpty: (identity: Identity) => call<IdentityGuardResult>("identity_create_if_empty", { identity }),
  identityUpdateGuarded: (identity: Identity, expectedEpoch: string) =>
    call<IdentityGuardResult>("identity_update_guarded", { identity, expectedEpoch }),
  restoreFullBackupAtomic: (identity: Identity, settingsEntries: SettingEntry[]) =>
    call<IdentityGuardResult>("restore_full_backup_atomic", { identity, settingsEntries }),
  commitReplacementWorkspaceAtomic: (
    identity: Identity,
    settingsEntries: SettingEntry[],
    contacts: ReplacementContactInput[],
    expectedEpoch?: string,
  ) => {
    const binding = getNativeSessionBinding();
    return call<IdentityGuardResult>("commit_replacement_workspace_atomic", {
      identity,
      settingsEntries,
      contacts,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(binding ? { rendererId: binding.rendererId, lockGen: binding.lockGen } : {}),
    });
  },
  failedUnlockIncrement: (limit: number, expectedEpoch?: string) =>
    call<FailedUnlockResult>(
      "failed_unlock_increment",
      expectedEpoch !== undefined ? { limit, expectedEpoch } : { limit },
    ),
  failedUnlockReset: (expectedEpoch?: string) =>
    call<SettingsGuardResult>("failed_unlock_reset", expectedEpoch !== undefined ? { expectedEpoch } : {}),

  contactsList: () => call<Contact[]>("contacts_list"),
  contactAdd: (
    contact: Omit<Contact, "id">,
    expectedEpoch?: string,
    expectedSessionToken?: number,
    clockEntry?: SettingEntry | null,
  ) =>
    call<Contact>("contact_add", {
      contact: { id: 0, ...contact },
      ...(clockEntry !== undefined ? { clockEntry } : {}),
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  contactUpdate: (
    contact: Contact,
    expectedEpoch?: string,
    expectedSessionToken?: number,
    clockEntry?: SettingEntry | null,
  ) =>
    call<Contact>("contact_update", {
      contact,
      ...(clockEntry !== undefined ? { clockEntry } : {}),
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  contactDelete: (id: number, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("contact_delete", {
      id,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  contactDeleteGuarded: (
    id: number,
    opts?: {
      maxMessageCreatedAt?: number | null;
      clockEntry?: SettingEntry | null;
      tombstoneEntry?: SettingEntry | null;
      expectedEpoch?: string;
      expectedSessionToken?: number;
    },
  ) =>
    call<ContactDeleteResult>("contact_delete_guarded", {
      id,
      ...(opts?.maxMessageCreatedAt !== undefined ? { maxMessageCreatedAt: opts.maxMessageCreatedAt } : {}),
      ...(opts?.clockEntry !== undefined ? { clockEntry: opts.clockEntry } : {}),
      ...(opts?.tombstoneEntry !== undefined ? { tombstoneEntry: opts.tombstoneEntry } : {}),
      ...(opts?.expectedEpoch !== undefined ? { expectedEpoch: opts.expectedEpoch } : {}),
      ...(opts?.expectedSessionToken !== undefined ? { expectedSessionToken: opts.expectedSessionToken } : {}),
    }),

  messagesList: (contactId: number | null) => call<Message[]>("messages_list", { contactId }),
  messagesListPage: (contactId: number | null, opts?: MessagePageOptions) =>
    call<MessagePageResult>("messages_list_page", buildMessagePageArgs({ contactId }, opts)),
  messagesListByGroup: (groupId: string) => call<Message[]>("messages_list_by_group", { groupId }),
  messagesListByGroupPage: (groupId: string, opts?: MessagePageOptions) =>
    call<MessagePageResult>("messages_list_by_group_page", buildMessagePageArgs({ groupId }, opts)),
  messageAdd: (message: Omit<Message, "id">, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<Message>("message_add", {
      message: { id: 0, channel: null, endpointId: null, ...message },
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  messageAddIfAbsent: (
    message: Omit<Message, "id">,
    expectedEpoch?: string,
    expectedSessionToken?: number,
    opts?: { requireOwnerExists?: boolean },
  ) =>
    call<MessageInsertResult>("message_add_if_absent", {
      message: { id: 0, channel: null, endpointId: null, ...message },
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
      ...(opts?.requireOwnerExists ? { requireOwnerExists: true } : {}),
    }),
  messageReplace: (params: {
    oldId: number;
    expectedMsgId: string;
    expectedSenderFpr?: string | null;
    allowedStatuses: Message["status"][];
    replacement: Omit<Message, "id">;
    expectedEpoch?: string;
    expectedSessionToken?: number;
    requireOwnerExists?: boolean;
  }) => {
    // R6-10: 非原生路径破坏性操作无条件强制要求活跃写会话令牌（不再因当前无活跃会话而放过）
    if (!inTauri()) {
      assertRequiredWriteSession(params.expectedSessionToken);
    }
    const binding = getNativeSessionBinding();
    return call<MessageReplaceResult>("message_replace", {
      oldId: params.oldId,
      expectedMsgId: params.expectedMsgId,
      ...(params.expectedSenderFpr !== undefined ? { expectedSenderFpr: params.expectedSenderFpr } : {}),
      allowedStatuses: params.allowedStatuses,
      replacement: { id: 0, channel: null, endpointId: null, ...params.replacement },
      ...(params.expectedEpoch !== undefined ? { expectedEpoch: params.expectedEpoch } : {}),
      ...(params.expectedSessionToken !== undefined ? { expectedSessionToken: params.expectedSessionToken } : {}),
      ...(binding ? { rendererId: binding.rendererId, lockGen: binding.lockGen } : {}),
      requireOwnerExists: true,
    });
  },
  messageSetStatus: (
    id: number,
    status: Message["status"],
    expectedEpoch?: string,
    expectedSessionToken?: number,
  ) =>
    call<MessageStatusUpdateResult>("message_set_status", {
      id,
      status,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  messageUpdateBody: (id: number, body: string, expectedEpoch?: string) =>
    call<void>(
      "message_update_body",
      expectedEpoch !== undefined ? { id, body, expectedEpoch } : { id, body },
    ),
  messageDelete: (id: number, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("message_delete", {
      id,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  messageDeleteConditional: (params: {
    id: number;
    expectedMsgId: string;
    expectedSenderFpr: string;
    allowedStatuses: Message["status"][];
    expectedContactId: number | null;
    expectedGroupId: string | null;
    expectedChannel: Message["channel"];
    expectedEndpointId: string | null;
    expectedEpoch?: string;
    expectedSessionToken?: number;
  }) => {
    // R6-10: 非原生路径破坏性操作无条件强制要求活跃写会话令牌（不再因当前无活跃会话而放过）
    if (!inTauri()) {
      assertRequiredWriteSession(params.expectedSessionToken);
    }
    const binding = getNativeSessionBinding();
    return call<MessageDeleteResult>("message_delete_conditional", {
      id: params.id,
      expectedMsgId: params.expectedMsgId,
      expectedSenderFpr: params.expectedSenderFpr,
      allowedStatuses: params.allowedStatuses,
      expectedContactId: params.expectedContactId,
      expectedGroupId: params.expectedGroupId,
      expectedChannel: params.expectedChannel ?? null,
      expectedEndpointId: params.expectedEndpointId ?? null,
      ...(params.expectedEpoch !== undefined ? { expectedEpoch: params.expectedEpoch } : {}),
      ...(params.expectedSessionToken !== undefined ? { expectedSessionToken: params.expectedSessionToken } : {}),
      ...(binding ? { rendererId: binding.rendererId, lockGen: binding.lockGen } : {}),
    });
  },
  messageExists: (msgId: string, senderFpr?: string | null, groupId?: string | null) =>
    call<boolean>("message_exists_by_msg_id", {
      msgId,
      ...(senderFpr ? { senderFpr } : {}),
      ...(groupId ? { groupId } : {}),
    }),

  groupsList: () => call<Group[]>("groups_list"),
  groupUpsert: (
    group: Group,
    expectedEpoch?: string,
    expectedSessionToken?: number,
    opts?: { renameOnlyIfExists?: boolean; expectedCurrentName?: string },
  ) =>
    call<Group>("group_upsert", {
      group: { ...group, membershipUnverified: Boolean(group.membershipUnverified) },
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
      ...(opts?.renameOnlyIfExists ? { renameOnlyIfExists: true } : {}),
      ...(opts?.expectedCurrentName !== undefined ? { expectedCurrentName: opts.expectedCurrentName } : {}),
    }),
  groupDelete: (
    id: string,
    expectedEpoch?: string,
    expectedSessionToken?: number,
    tombstoneEntry?: SettingEntry | null,
    onlyIfEmpty?: { expectedCreatedAt: number; expectedCreator: string; maxMembers: number } | null,
  ) =>
    call<void>("group_delete", {
      id,
      ...(tombstoneEntry ? { tombstoneEntry } : {}),
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
      ...(onlyIfEmpty
        ? {
            onlyIfEmptyCreatedAt: onlyIfEmpty.expectedCreatedAt,
            onlyIfEmptyCreator: onlyIfEmpty.expectedCreator,
            onlyIfEmptyMaxMembers: onlyIfEmpty.maxMembers,
          }
        : {}),
    }),

  partialList: () => call<PartialMessage[]>("partial_list"),
  partialUpsert: (partial: PartialMessage, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("partial_upsert", {
      partial,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),
  partialDelete: (msgId: string, expectedEpoch?: string, expectedSessionToken?: number) =>
    call<void>("partial_delete", {
      msgId,
      ...(expectedEpoch !== undefined ? { expectedEpoch } : {}),
      ...(expectedSessionToken !== undefined ? { expectedSessionToken } : {}),
    }),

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

  wipeAll: (expectedEpoch?: string) => runResetCommand("wipe_all", expectedEpoch),
  secureShredAll: (expectedEpoch?: string) => runResetCommand("secure_shred_all", expectedEpoch),
  writeTextFile: (path: string, contents: string) => call<void>("write_text_file", { path, contents }),
  exportIdentityPrivateKeyToPath: (
    destPath: string,
    auth: { rendererId: string; lockGen: number; sessionRev: number },
  ) =>
    call<void>("export_identity_private_key_to_path", {
      destPath,
      rendererId: auth.rendererId,
      lockGen: auth.lockGen,
      sessionRev: auth.sessionRev,
    }),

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

  sendLocalNotification: (title: string, body: string) =>
    call<boolean>("core_send_local_notification", { title, body }),
  updateDownloadAsset: (opts: {
    downloadId: string;
    assetUrl: string;
    expectedSha256: string | null;
    expectedSize: number;
    preferredRoute: "gh-proxy.com" | "ghproxy.net" | "github";
  }) =>
    call<UpdateDownloadResult>("core_update_download_asset", {
      downloadId: opts.downloadId,
      assetUrl: opts.assetUrl,
      expectedSha256: opts.expectedSha256,
      expectedSize: opts.expectedSize,
      preferredRoute: opts.preferredRoute,
    }),
  updateCancelDownload: (downloadId: string) =>
    call<boolean>("core_update_cancel_download", { downloadId }),
  updateInstallFile: (path: string, expectedSha256: string) =>
    call<void>("core_update_install_file", { path, expectedSha256 }),
};
