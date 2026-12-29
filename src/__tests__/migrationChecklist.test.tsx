// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const attachmentInfoMock = vi.fn();

vi.mock("../lib/db", () => ({
  tauri: {
    attachmentInfo: (...args: unknown[]) => attachmentInfoMock(...args),
  },
}));

vi.mock("../lib/store", () => ({
  useStore: vi.fn(),
}));

import { useStore } from "../lib/store";
import { encodeAttachmentMessage, generateFileId } from "../lib/fileTransfer";
import {
  buildHistorySyncSummary,
  classifyAttachmentStatus,
  clearMigrationHandoff,
  describePlaceholderNextStep,
  evaluateOldDeviceStatus,
  evaluatePlaceholderFetchEligibility,
  findMatchingTransfer,
  getMigrationHandoff,
  probeAttachmentSlots,
  setMigrationHandoff,
  subscribeMigrationHandoff,
  verifyAttachmentInfoMatchesDescriptor,
  type OutgoingHistorySyncWithStats,
} from "../lib/migrationChecklist";
import type { AttachmentInfo, FileTransferState, Message } from "../lib/types";
import HistorySyncModal from "../components/HistorySyncModal";
import Onboarding from "../components/Onboarding";
import SettingsView from "../components/SettingsView";

function makeMsg(overrides: Partial<Message> & Pick<Message, "id" | "msgId" | "body">): Message {
  return {
    contactId: 1,
    groupId: null,
    direction: "in",
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: "b".repeat(40),
    channel: "relay",
    createdAt: 1000 + overrides.id,
    ...overrides,
  };
}

function makeAttachmentBody(fileId: string, opts?: { name?: string; storageId?: string; cancelled?: boolean; syncedFromOtherDevice?: boolean }) {
  return encodeAttachmentMessage({
    fileId,
    name: opts?.name ?? "contract.pdf",
    mime: "application/pdf",
    size: 4096,
    sha256: "a".repeat(64),
    totalChunks: 1,
    ...(opts?.storageId ? { storageId: opts.storageId } : {}),
    ...(opts?.cancelled ? { cancelled: true } : {}),
    syncedFromOtherDevice: opts?.syncedFromOtherDevice ?? true,
  });
}

function makeBaseStore(overrides: Record<string, unknown> = {}) {
  return {
    ready: true,
    initState: "ready",
    unlocked: true,
    hasIdentity: true,
    identity: {
      name: "林岚",
      email: "lin@example.com",
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "",
      fingerprint: "a".repeat(40),
      curve: "curve25519",
      hasPassphrase: true,
      createdAt: 1000,
    },
    contacts: [],
    groups: [],
    messages: {},
    fileTransfers: {},
    settings: {
      blockSize: 1200,
      autoLockMins: 0,
      lockOnBlur: false,
      syncSmallImages: true,
      compressImages: true,
      useRelayBlobBypass: true,
      readReceipts: true,
      desktopNotifications: true,
      updateDownloadMode: "gh-proxy.com",
      autoCheckUpdates: false,
      ignoredUpdateVersion: "",
    },
    wipeProtection: { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 },
    deviceId: "dev_new_0001",
    deviceName: "新笔记本",
    relayStatus: "online",
    relayDeviceSyncEnabled: true,
    relayDeviceCount: 2,
    relayDevices: [],
    roomEndpoints: [],
    profiles: [],
    activeProfileId: "default",
    securityPosture: null,
    refreshRelayDevices: vi.fn().mockResolvedValue([]),
    renameRelayDevice: vi.fn().mockResolvedValue(true),
    revokeRelayDevice: vi.fn().mockResolvedValue(true),
    requestHistorySync: vi.fn().mockResolvedValue(true),
    incomingHistorySync: null,
    outgoingHistorySync: null,
    approveHistorySync: vi.fn().mockResolvedValue(undefined),
    rejectHistorySync: vi.fn().mockResolvedValue(undefined),
    cancelHistorySync: vi.fn().mockResolvedValue(undefined),
    dismissHistorySyncModal: vi.fn(),
    exportFullBackup: vi.fn().mockResolvedValue("{}"),
    importFullBackup: vi.fn().mockResolvedValue(undefined),
    importIdentityFlow: vi.fn().mockResolvedValue(undefined),
    createIdentity: vi.fn().mockResolvedValue(undefined),
    setSetting: vi.fn().mockResolvedValue(undefined),
    changePass: vi.fn().mockResolvedValue(undefined),
    wipeData: vi.fn().mockResolvedValue(undefined),
    toast: vi.fn(),
    lock: vi.fn(),
    setView: vi.fn(),
    pqFpr: "p".repeat(64),
    pqAnchor: "q".repeat(64),
    myOrg: null,
    rotateKeys: vi.fn().mockResolvedValue(undefined),
    selfRevoke: vi.fn().mockResolvedValue(undefined),
    revokeContact: vi.fn().mockResolvedValue(undefined),
    createOrg: vi.fn().mockResolvedValue(undefined),
    issueCertTo: vi.fn().mockResolvedValue(undefined),
    setWipePassphrase: vi.fn().mockResolvedValue(undefined),
    clearWipePassphrase: vi.fn().mockResolvedValue(undefined),
    setFailedWipeLimit: vi.fn().mockResolvedValue(undefined),
    refreshSecurityPosture: vi.fn().mockResolvedValue(undefined),
    isHistorySyncedMessageId: vi.fn().mockReturnValue(true),
    ...overrides,
  };
}

function makeDoneOutgoing(overrides: Partial<OutgoingHistorySyncWithStats> = {}): OutgoingHistorySyncWithStats {
  return {
    sessionId: "0123456789abcdef0123456789abcdef",
    targetDeviceId: "dev_old_0001",
    targetDeviceName: "旧手机",
    pairCode: "123 456",
    expiresAt: Date.now() + 60_000,
    phase: "done",
    totalBatches: 1,
    receivedBatches: 1,
    importedContacts: 1,
    skippedContacts: 0,
    importedGroups: 0,
    importedMessages: 4,
    skippedMessages: 0,
    totalContacts: 1,
    totalGroups: 0,
    totalMessages: 4,
    error: null,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  clearMigrationHandoff();
  sessionStorage.clear();
  localStorage.clear();
  attachmentInfoMock.mockResolvedValue({ exists: false, size: 0, verified: false } satisfies AttachmentInfo);
});

afterEach(() => {
  cleanup();
  clearMigrationHandoff();
});

describe("migrationChecklist pure stats & handoff helpers", () => {
  it("验收口径：1 联系人 4 消息含 1 附件占位 => 4 记录 0 已保存 1 待补 0 失败 0 跳过", () => {
    const fileId = generateFileId();
    const slot = "f".repeat(32);
    const messages = {
      "1": [
        makeMsg({ id: 1, msgId: "M1", body: "你好" }),
        makeMsg({ id: 2, msgId: "M2", body: "在吗" }),
        makeMsg({ id: 3, msgId: "M3", body: "发你文档" }),
        makeMsg({ id: 4, msgId: "M4", body: makeAttachmentBody(fileId, { storageId: slot }) }),
      ],
    };
    const summary = buildHistorySyncSummary(
      makeDoneOutgoing({
        importedContacts: 1,
        importedGroups: 0,
        importedMessages: 4,
        syncedMessageIds: [1, 2, 3, 4],
        failedContacts: 0,
        failedGroups: 0,
        failedMessages: 0,
        skippedGroups: 0,
      }),
      messages,
      {},
      { [slot]: { ok: true, info: { exists: false, size: 0, verified: false } } },
    );

    expect(summary.importedContacts).toBe(1);
    expect(summary.recordCount).toBe(4);
    expect(summary.attachments.unavailable).toBe(false);
    expect(summary.attachments.saved).toBe(0);
    expect(summary.attachments.placeholderPending).toBe(1);
    expect(summary.totalFailed).toBe(0);
    expect(summary.totalPureSkipped).toBe(0);
  });

  it("准确区分已保存、未校验失败、传输中待补、探针异常失败与取消跳过，且 failed 作为 skipped 子集不重复计数", async () => {
    const fSaved = generateFileId();
    const fUnverified = generateFileId();
    const fReceiving = generateFileId();
    const fProbeErr = generateFileId();
    const fCancelled = generateFileId();
    const fOldSync = generateFileId();

    const sSaved = "1".repeat(32);
    const sUnverified = "2".repeat(32);
    const sReceiving = "3".repeat(32);
    const sProbeErr = "4".repeat(32);
    const sCancelled = "5".repeat(32);
    const sOldSync = "6".repeat(32);

    const probeMap = await probeAttachmentSlots(
      [sSaved, sUnverified, sReceiving, sProbeErr, sCancelled],
      async (sid) => {
        if (sid === sSaved) return { exists: true, size: 1200, verified: true };
        if (sid === sUnverified) return { exists: true, size: 1200, verified: false };
        if (sid === sReceiving) return { exists: true, size: 512, verified: false };
        if (sid === sProbeErr) throw new Error("disk unreadable");
        return { exists: false, size: 0, verified: false };
      },
    );

    const fileTransfers: Record<string, FileTransferState> = {
      [sReceiving]: {
        fileId: fReceiving,
        storageId: sReceiving,
        name: "recv.bin",
        mime: "application/octet-stream",
        size: 1024,
        direction: "in",
        completedChunks: 1,
        totalChunks: 2,
        status: "receiving",
      },
    };

    const messages = {
      "1": [
        makeMsg({ id: 99, msgId: "OLD-ATT", body: makeAttachmentBody(fOldSync, { storageId: sOldSync }) }),
        makeMsg({ id: 10, msgId: "A1", body: makeAttachmentBody(fSaved, { storageId: sSaved }) }),
        makeMsg({ id: 11, msgId: "A2", body: makeAttachmentBody(fUnverified, { storageId: sUnverified }) }),
        makeMsg({ id: 12, msgId: "A3", body: makeAttachmentBody(fReceiving, { storageId: sReceiving }) }),
        makeMsg({ id: 13, msgId: "A4", body: makeAttachmentBody(fProbeErr, { storageId: sProbeErr }) }),
        makeMsg({ id: 14, msgId: "A5", body: makeAttachmentBody(fCancelled, { storageId: sCancelled, cancelled: true }) }),
      ],
    };

    const summary = buildHistorySyncSummary(
      makeDoneOutgoing({
        importedContacts: 1,
        importedGroups: 1,
        importedMessages: 6,
        skippedContacts: 2,
        failedContacts: 1,
        skippedGroups: 1,
        failedGroups: 0,
        skippedMessages: 3,
        failedMessages: 1,
        // 不包含旧同步消息 99，且包含一条尚未载入内存的主键 500
        syncedMessageIds: [10, 11, 12, 13, 14, 500],
      }),
      messages,
      fileTransfers,
      probeMap,
    );

    expect(summary.attachments.saved).toBe(1);
    expect(summary.attachments.placeholderPending).toBe(1);
    expect(summary.attachments.failed).toBe(2);
    expect(summary.attachments.skipped).toBe(1);
    expect(summary.attachments.missingMessageCount).toBe(1);
    // failed 是 skipped 的子集：recordFailed = 1 + 0 + 1 = 2；recordPureSkipped = (2-1) + (1-0) + (3-1) = 4
    expect(summary.recordFailed).toBe(2);
    expect(summary.recordPureSkipped).toBe(4);
    expect(summary.totalFailed).toBe(4);
    expect(summary.totalPureSkipped).toBe(5);
  });

  it("缺少 syncedMessageIds 时标记 unavailable，绝不回退到累计历史 ID", () => {
    const fileId = generateFileId();
    const summary = buildHistorySyncSummary(
      makeDoneOutgoing({ importedMessages: 4 }),
      { "1": [makeMsg({ id: 1, msgId: "M1", body: makeAttachmentBody(fileId) })] },
      {},
      {},
    );
    expect(summary.attachments.unavailable).toBe(true);
    expect(summary.attachments.saved).toBe(0);
    expect(summary.attachments.placeholderPending).toBe(0);
  });

  it("evaluateOldDeviceStatus 覆盖中继离线、不支持同步、无其他设备、旧机离线与就绪", () => {
    expect(evaluateOldDeviceStatus({ relayStatus: "offline", relayDeviceSyncEnabled: true }).kind).toBe("relay_offline");
    expect(evaluateOldDeviceStatus({ relayStatus: "online", relayDeviceSyncEnabled: false }).kind).toBe("sync_unsupported");
    expect(
      evaluateOldDeviceStatus({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        currentDeviceId: "me",
        relayDevices: [{ deviceId: "me", deviceName: "本机", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: true }],
      }).kind,
    ).toBe("no_other_device");
    expect(
      evaluateOldDeviceStatus({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        currentDeviceId: "me",
        relayDevices: [
          { deviceId: "me", deviceName: "本机", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: true },
          { deviceId: "old", deviceName: "旧机", online: false, createdAt: 1, lastSeenAt: 1, isCurrent: false },
        ],
      }).kind,
    ).toBe("old_device_offline");
    expect(
      evaluateOldDeviceStatus({
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        currentDeviceId: "me",
        relayDevices: [
          { deviceId: "me", deviceName: "本机", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: true },
          { deviceId: "old", deviceName: "旧机", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: false },
        ],
      }).kind,
    ).toBe("ready");
  });

  it("严格校验 verified===true 与 plainSize/sha256/totalChunks，显式 storageId 不回退 fileId，probeAttachmentSlots 限流并发", async () => {
    const att = { size: 4096, sha256: "a".repeat(64), totalChunks: 2 };
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, plainSize: 4096, sha256: "A".repeat(64), totalChunks: 2 }, att)).toEqual({ status: "verified" });
    // verified undefined 或 false 一律拒绝视为已保存
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096 } as unknown as AttachmentInfo, att)).toEqual({ status: "unverified" });
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: false }, att)).toEqual({ status: "unverified" });
    // plainSize / sha256 / invalid totalChunks 冲突
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, plainSize: 999, sha256: "a".repeat(64), totalChunks: 2 }, att)).toEqual({ status: "mismatch", reason: "plain_size_mismatch" });
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, plainSize: 4096, sha256: "b".repeat(64), totalChunks: 2 }, att)).toEqual({ status: "mismatch", reason: "sha256_mismatch" });
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, plainSize: 4096, sha256: "a".repeat(64), totalChunks: 0 }, att)).toEqual({ status: "mismatch", reason: "total_chunks_invalid" });
    // 缺少 plainSize 或 sha256 时 totalChunks 不等判冲突；同时匹配时兼容旧版 WebDB 迁移本地分片计数
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, totalChunks: 3 }, att)).toEqual({ status: "mismatch", reason: "total_chunks_mismatch" });
    expect(verifyAttachmentInfoMatchesDescriptor({ exists: true, size: 4096, verified: true, plainSize: 4096, sha256: "a".repeat(64), totalChunks: 3 }, att)).toEqual({ status: "verified" });

    // 显式 storageId 绝不回退匹配 fileId 的其他传输
    const fileId = generateFileId();
    const otherTransfer: FileTransferState = {
      fileId,
      storageId: "9".repeat(32),
      name: "other.bin",
      mime: "application/octet-stream",
      size: 100,
      direction: "in",
      completedChunks: 1,
      totalChunks: 1,
      status: "cancelled",
    };
    expect(findMatchingTransfer({ [fileId]: otherTransfer }, { fileId, storageId: "1".repeat(32) })).toBeUndefined();
    expect(findMatchingTransfer({ [fileId]: otherTransfer }, { fileId })).toBeUndefined();

    // 并发上限校验
    let active = 0;
    let maxActive = 0;
    const ids = Array.from({ length: 25 }, (_, i) => String(i).padStart(16, "0"));
    const probed = await probeAttachmentSlots(
      ids,
      async (sid) => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 5));
        active -= 1;
        return { exists: false, size: 0, verified: false };
      },
      { concurrency: 4 },
    );
    expect(Object.keys(probed)).toHaveLength(25);
    expect(maxActive).toBeLessThanOrEqual(4);
    expect(maxActive).toBeGreaterThanOrEqual(2);
  });

  it("导入交接标记仅驻留内存，绝不写入 localStorage 或 sessionStorage", () => {
    const listener = vi.fn();
    const unsub = subscribeMigrationHandoff(listener);
    setMigrationHandoff("full_backup", 1700000000000);
    expect(getMigrationHandoff()).toEqual({ kind: "full_backup", importedAt: 1700000000000 });
    expect(listener).toHaveBeenCalledTimes(1);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    clearMigrationHandoff();
    expect(getMigrationHandoff()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(2);
    unsub();
  });

  it("evaluatePlaceholderFetchEligibility 区分可取回、原消息已取消、超 16 MiB、独立房间与缺字段保守提示", () => {
    const validAtt = {
      fileId: generateFileId(),
      name: "doc.pdf",
      mime: "application/pdf",
      size: 16 * 1024 * 1024,
      sha256: "a".repeat(64),
      totalChunks: 86,
      syncedFromOtherDevice: true,
    };
    const dmMsg = { channel: "relay" as const, contactId: 1, groupId: null };

    expect(evaluatePlaceholderFetchEligibility(validAtt, dmMsg)).toBe("eligible");
    expect(describePlaceholderNextStep({ eligibility: "eligible", attemptState: "none" })).toContain("16 MiB");
    expect(describePlaceholderNextStep({ eligibility: "eligible", attemptState: "none" })).toContain("批准");

    // 原消息明确 cancelled 绝不引导取回
    expect(evaluatePlaceholderFetchEligibility({ ...validAtt, cancelled: true }, dmMsg)).toBe("cancelled_original");
    expect(describePlaceholderNextStep({ eligibility: "cancelled_original" })).toContain("不可向旧设备取回");

    // 超 16 MiB / 独立房间 / 缺必要字段保守提示
    expect(evaluatePlaceholderFetchEligibility({ ...validAtt, size: 16 * 1024 * 1024 + 1 }, dmMsg)).toBe("over_limit");
    expect(evaluatePlaceholderFetchEligibility(validAtt, { channel: "room", contactId: 1, groupId: null })).toBe("room_unsupported");
    expect(evaluatePlaceholderFetchEligibility({ ...validAtt, sha256: "short" }, dmMsg)).toBe("unknown");
    expect(evaluatePlaceholderFetchEligibility(validAtt, { channel: "relay", contactId: null, groupId: null })).toBe("unknown");
    expect(describePlaceholderNextStep({ eligibility: "unknown" })).toContain("无法判断是否支持");

    // classifyAttachmentStatus：原消息 cancelled 计 skipped；仅取消占位取回仍计 placeholder_pending
    const slot = "c".repeat(32);
    const tfCancelled: FileTransferState = {
      fileId: validAtt.fileId,
      storageId: slot,
      name: "doc.pdf",
      mime: "application/pdf",
      size: validAtt.size,
      direction: "in",
      completedChunks: 0,
      totalChunks: validAtt.totalChunks,
      status: "cancelled",
    };
    expect(
      classifyAttachmentStatus(
        { messageId: 1, storageId: slot, fileId: validAtt.fileId, att: { ...validAtt, storageId: slot } },
        { [slot]: tfCancelled },
        { [slot]: { ok: true, info: { exists: false, size: 0, verified: false } } },
      ),
    ).toBe("placeholder_pending");
    expect(
      classifyAttachmentStatus(
        { messageId: 2, storageId: slot, fileId: validAtt.fileId, att: { ...validAtt, storageId: slot, cancelled: true } },
        {},
        { [slot]: { ok: true, info: { exists: false, size: 0, verified: false } } },
      ),
    ).toBe("skipped");
  });
});

describe("Migration Checklist & History Sync UI", () => {
  it("HistorySyncModal 验收：1 联系人 4 消息含 1 附件渲染 4 记录 0 已保存 1 待补，且第二次无附件同步不串入旧附件", async () => {
    const fileId = generateFileId();
    const slot = "b".repeat(32);
    const messages = {
      "1": [
        makeMsg({ id: 1, msgId: "M1", body: "a" }),
        makeMsg({ id: 2, msgId: "M2", body: "b" }),
        makeMsg({ id: 3, msgId: "M3", body: "c" }),
        makeMsg({ id: 4, msgId: "M4", body: makeAttachmentBody(fileId, { storageId: slot }) }),
        makeMsg({ id: 5, msgId: "M5", body: "second sync 1" }),
        makeMsg({ id: 6, msgId: "M6", body: "second sync 2" }),
      ],
    };

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        // 即使累计历史 ID 对所有消息都返回 true，UI 也必须严格依赖 syncedMessageIds
        isHistorySyncedMessageId: () => true,
        outgoingHistorySync: makeDoneOutgoing({
          sessionId: "11111111111111111111111111111111",
          importedContacts: 1,
          importedGroups: 0,
          importedMessages: 4,
          syncedMessageIds: [1, 2, 3, 4],
          failedContacts: 0,
          failedGroups: 0,
          failedMessages: 0,
          skippedGroups: 0,
        }),
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { rerender } = render(<HistorySyncModal />);
    await waitFor(() => expect(screen.getByTestId("history-sync-stat-pending").textContent).toBe("1"));
    expect(screen.getByTestId("history-sync-stat-records").textContent).toBe("4");
    expect(screen.getByTestId("history-sync-stat-saved").textContent).toBe("0");
    expect(screen.getByTestId("history-sync-stat-pending").textContent).toBe("1");
    expect(screen.getByTestId("history-sync-stat-failed").textContent).toBe("0");
    expect(screen.getByTestId("history-sync-stat-skipped").textContent).toBe("0");
    expect(screen.getByTestId("history-sync-stats-line").textContent).toContain("4 记录 · 0 已保存 · 1 待补");
    expect(screen.getByTestId("history-sync-placeholder-hint")).toBeTruthy();

    // 同一次解锁内发起第二次同步（仅导入 2 条纯文本），不得串入第一次的附件 #4
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        isHistorySyncedMessageId: () => true,
        outgoingHistorySync: makeDoneOutgoing({
          sessionId: "22222222222222222222222222222222",
          importedContacts: 0,
          importedGroups: 0,
          importedMessages: 2,
          totalContacts: 0,
          totalMessages: 2,
          syncedMessageIds: [5, 6],
          failedContacts: 0,
          failedGroups: 0,
          failedMessages: 0,
          skippedGroups: 0,
        }),
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<HistorySyncModal />);
    await waitFor(() => expect(screen.getByTestId("history-sync-stat-records").textContent).toBe("2"));
    expect(screen.getByTestId("history-sync-stat-saved").textContent).toBe("0");
    expect(screen.getByTestId("history-sync-stat-pending").textContent).toBe("0");
    expect(screen.queryByTestId("history-sync-placeholder-hint")).toBeNull();
  });

  it("HistorySyncModal 对缺少 syncedMessageIds 如实展示不可用，并在响应端明确身份/记录/原件范围及离线错误提示", () => {
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages: { "1": [makeMsg({ id: 1, msgId: "M1", body: makeAttachmentBody(generateFileId()) })] },
        outgoingHistorySync: makeDoneOutgoing({
          importedMessages: 1,
          skippedMessages: 2,
        }),
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { rerender } = render(<HistorySyncModal />);
    expect(screen.getByTestId("history-sync-stat-saved").textContent).toBe("—");
    expect(screen.getByTestId("history-sync-stat-pending").textContent).toBe("—");
    expect(screen.getByTestId("history-sync-attachments-unavailable")).toBeTruthy();
    expect(screen.getByTestId("history-sync-failed-unseparated")).toBeTruthy();

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        incomingHistorySync: {
          sessionId: "33333333333333333333333333333333",
          requesterDeviceId: "dev_new_0002",
          requesterName: "新手机",
          pairCode: "654 321",
          expiresAt: Date.now() + 60_000,
          phase: "awaiting_approval",
          totalBatches: 1,
          sentBatches: 0,
          totalContacts: 1,
          totalGroups: 0,
          totalMessages: 4,
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<HistorySyncModal />);
    const scope = screen.getByTestId("history-sync-scope-responder").textContent ?? "";
    expect(scope).toContain("身份密钥");
    expect(scope).toContain("不包含");
    expect(scope).toContain("聊天记录");
    expect(scope).toContain("附件原件");
    expect(scope).toContain("不含原件");

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        incomingHistorySync: null,
        outgoingHistorySync: makeDoneOutgoing({
          phase: "error",
          error: "目标设备已离线或已被移除",
        }),
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<HistorySyncModal />);
    expect(screen.getByTestId("history-offline-tip")).toBeTruthy();
  });

  it("Onboarding 导入前明确范围，导入成功后写入内存交接并直接定位设置页（不写 WebStorage），失败不跳转", async () => {
    const setView = vi.fn();
    const importFullBackup = vi.fn()
      .mockRejectedValueOnce(new Error("口令错误"))
      .mockResolvedValueOnce(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({ hasIdentity: false, unlocked: false, setView, importFullBackup }) as unknown as ReturnType<typeof useStore>,
    );

    render(<Onboarding />);
    fireEvent.click(screen.getByRole("button", { name: "导入已有身份" }));
    expect(screen.getByTestId("onboarding-import-scope").textContent).toContain("身份");
    expect(screen.getByTestId("onboarding-import-scope").textContent).toContain("聊天记录");
    expect(screen.getByTestId("onboarding-import-scope").textContent).toContain("附件原件");
    expect(screen.getByTestId("onboarding-import-scope").textContent).toContain("离线");

    fireEvent.change(screen.getByLabelText("完整加密备份或 PGP 私钥"), {
      target: { value: '{"v":2,"kind":"pigeon-full-backup"}' },
    });
    fireEvent.change(screen.getByLabelText(/备份 \/ 私钥口令/), { target: { value: "wrong-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "导入身份" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("口令错误"));
    expect(setView).not.toHaveBeenCalled();
    expect(getMigrationHandoff()).toBeNull();

    fireEvent.change(screen.getByLabelText(/备份 \/ 私钥口令/), { target: { value: "good-pass" } });
    fireEvent.click(screen.getByRole("button", { name: "导入身份" }));
    await waitFor(() => expect(setView).toHaveBeenCalledWith({ type: "settings" }));
    expect(getMigrationHandoff()?.kind).toBe("full_backup");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("Onboarding 挂载清除旧交接标记，导入仅 PGP 私钥后标记 pgp_private_key 并直达设置页", async () => {
    setMigrationHandoff("full_backup");
    const setView = vi.fn();
    const importIdentityFlow = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({ hasIdentity: false, unlocked: false, setView, importIdentityFlow }) as unknown as ReturnType<typeof useStore>,
    );

    render(<Onboarding />);
    expect(getMigrationHandoff()).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "导入已有身份" }));
    fireEvent.change(screen.getByLabelText("完整加密备份或 PGP 私钥"), {
      target: { value: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nkey\n-----END PGP PRIVATE KEY BLOCK-----" },
    });
    const pgpScope = screen.getByTestId("onboarding-import-scope").textContent ?? "";
    expect(pgpScope).toContain("无法与原旧机同步历史");
    expect(pgpScope).toContain("完整加密身份备份");
    fireEvent.change(screen.getByLabelText(/备份 \/ 私钥口令/), { target: { value: "pgp-pass-1" } });
    fireEvent.click(screen.getByRole("button", { name: "导入身份" }));
    await waitFor(() => expect(setView).toHaveBeenCalledWith({ type: "settings" }));
    expect(getMigrationHandoff()?.kind).toBe("pgp_private_key");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("SettingsView 导出前展示范围清单（单 Primary CTA），导入后直达设备页并明确旧机离线与收起提示", async () => {
    const fileId = generateFileId();
    const slot = "c".repeat(32);
    const messages = {
      "1": [makeMsg({ id: 1, msgId: "M1", body: makeAttachmentBody(fileId, { storageId: slot }) })],
    };
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        relayStatus: "online",
        relayDeviceSyncEnabled: true,
        relayDeviceCount: 2,
        relayDevices: [
          { deviceId: "dev_new_0001", deviceName: "本机", online: true, createdAt: 1, lastSeenAt: 2, isCurrent: true },
          { deviceId: "dev_old_0001", deviceName: "旧手机", online: false, createdAt: 1, lastSeenAt: 1, isCurrent: false },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { container, unmount } = render(<SettingsView initialTab="identity" />);
    await waitFor(() =>
      expect(screen.getByTestId("migration-export-scope").textContent).toContain("0 已保存 · 1 待补"),
    );
    fireEvent.click(screen.getByRole("button", { name: "导出完整加密备份" }));
    expect(screen.getByTestId("export-scope-confirm").textContent).toContain("附件原件");
    const visiblePrimaries = Array.from(container.querySelectorAll(".button.primary")).filter(
      (el) => !el.closest("[hidden]"),
    );
    expect(visiblePrimaries).toHaveLength(1);
    unmount();

    // 模拟从 Onboarding 刚导入完 PGP 私钥进入 SettingsView（未传 initialTab，应直接落在设备与多端同步页且不承诺旧机兼容同步）
    act(() => {
      setMigrationHandoff("pgp_private_key");
    });
    render(<SettingsView />);
    const checklist = screen.getByTestId("migration-post-import-checklist");
    expect(checklist.textContent).toContain("无法从原旧机同步历史");
    expect(checklist.textContent).toContain("完整加密身份备份");
    expect(checklist.textContent).toContain("无法向原旧机请求取回原件");
    expect(within(checklist).getByTestId("old-device-sync-status").getAttribute("data-status")).toBe("incompatible_key_only");
    expect(within(checklist).getByTestId("old-device-sync-status").textContent).toContain("不支持从原旧机同步历史记录");
    await waitFor(() =>
      expect(within(checklist).getByTestId("device-attachment-inventory").textContent).toContain("0 已保存 · 1 待补"),
    );
    // 不增加多余的「同步历史记录」或「移除」按钮，避免破坏设备管理断言
    expect(screen.queryAllByRole("button", { name: /同步历史记录/ })).toHaveLength(0);
    expect(screen.getAllByRole("button", { name: "移除" })).toHaveLength(1);

    fireEvent.click(within(checklist).getByRole("button", { name: "收起提示" }));
    await waitFor(() => expect(getMigrationHandoff()).toBeNull());
  });

  it("SettingsView 仅探测当前可见选项卡，compact 确认框不探测，且相关传输进入 ready 终态后自动重探", async () => {
    const fileId = generateFileId();
    const slot = "d".repeat(32);
    const messages = {
      "1": [makeMsg({ id: 1, msgId: "M1", body: makeAttachmentBody(fileId, { storageId: slot }) })],
    };
    const base = makeBaseStore({ messages, fileTransfers: {} });
    vi.mocked(useStore).mockReturnValue(base as unknown as ReturnType<typeof useStore>);

    const { rerender } = render(<SettingsView initialTab="security" />);
    await new Promise((r) => setTimeout(r, 20));
    // 隐藏的 identity / devices 页在停留在 security 时不得触发任何 attachmentInfo 探测
    expect(attachmentInfoMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("tab", { name: "身份与备份" }));
    await waitFor(() => expect(attachmentInfoMock).toHaveBeenCalledTimes(1));
    // 展开 compact 范围确认文案不得触发额外探测
    fireEvent.click(screen.getByRole("button", { name: "导出完整加密备份" }));
    await new Promise((r) => setTimeout(r, 20));
    expect(attachmentInfoMock).toHaveBeenCalledTimes(1);

    // 切到设备页后触发探测，随后传输进入 ready 终态必须重新探测并刷新为已保存
    fireEvent.click(screen.getByRole("tab", { name: "设备与多端同步" }));
    await waitFor(() => expect(screen.getByTestId("device-attachment-inventory").textContent).toContain("0 已保存 · 1 待补"));
    const callsBeforeReady = attachmentInfoMock.mock.calls.length;

    attachmentInfoMock.mockResolvedValue({
      exists: true,
      size: 4096,
      verified: true,
      plainSize: 4096,
      sha256: "a".repeat(64),
      totalChunks: 1,
    } satisfies AttachmentInfo);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        fileTransfers: {
          [slot]: {
            fileId,
            storageId: slot,
            name: "contract.pdf",
            mime: "application/pdf",
            size: 4096,
            direction: "in",
            completedChunks: 1,
            totalChunks: 1,
            status: "ready",
          },
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<SettingsView initialTab="security" />);
    await waitFor(() => expect(attachmentInfoMock.mock.calls.length).toBeGreaterThan(callsBeforeReady));
    await waitFor(() => expect(screen.getByTestId("device-attachment-inventory").textContent).toContain("1 已保存 · 0 待补"));
  });

  it("SettingsView 在未连接私人中继时明确提示无法确认旧机在线且引导连接", () => {
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayStatus: "disconnected",
        relayDeviceSyncEnabled: false,
        relayDevices: [],
      }) as unknown as ReturnType<typeof useStore>,
    );
    render(<SettingsView initialTab="devices" />);
    const status = screen.getByTestId("old-device-sync-status");
    expect(status.getAttribute("data-status")).toBe("relay_offline");
    expect(status.textContent).toContain("未连接私人中继");
    expect(screen.getByTestId("migration-post-import-checklist").textContent).toContain("私人中继");
    expect(screen.getByTestId("migration-post-import-checklist").textContent).toContain("16 MiB");
  });
});
