// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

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
  buildTransferCenterSummary,
  formatMissingIndices,
  formatRelayQueueSummary,
  parsePartialProgress,
} from "../lib/transferCenter";
import type { AttachmentInfo, FileTransferState, Message, PartialMessage } from "../lib/types";
import TransferCenter from "../components/TransferCenter";
import SettingsView from "../components/SettingsView";

function makeMsg(overrides: Partial<Message> & Pick<Message, "id" | "msgId" | "body">): Message {
  return {
    contactId: 1,
    groupId: null,
    direction: "out",
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: "a".repeat(40),
    channel: "relay",
    createdAt: 1_700_000_000_000 + overrides.id * 1000,
    ...overrides,
  };
}

function makeAttachmentBody(
  fileId: string,
  opts?: { name?: string; storageId?: string; size?: number; cancelled?: boolean; syncedFromOtherDevice?: boolean },
) {
  return encodeAttachmentMessage({
    fileId,
    name: opts?.name ?? "report.pdf",
    mime: "application/pdf",
    size: opts?.size ?? 2048,
    sha256: "b".repeat(64),
    totalChunks: 4,
    ...(opts?.storageId ? { storageId: opts.storageId } : {}),
    ...(opts?.cancelled ? { cancelled: true } : {}),
    ...(opts?.syncedFromOtherDevice ? { syncedFromOtherDevice: true } : {}),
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
    contacts: [
      { id: 1, name: "张三", publicKey: "PUB", fingerprint: "b".repeat(40), verified: true, createdAt: 100 },
    ],
    groups: [
      { id: "g_alpha1", name: "项目组", creator: "a".repeat(40), members: ["a".repeat(40)], createdAt: 200 },
    ],
    messages: {},
    partials: [],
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
    relayDevices: [
      { deviceId: "dev_new_0001", deviceName: "本机", online: true, createdAt: 1, lastSeenAt: 2, isCurrent: true },
      { deviceId: "dev_old_0001", deviceName: "旧手机", online: false, createdAt: 1, lastSeenAt: 1, isCurrent: false },
    ],
    relayQueueStats: null,
    relayQueueStatsUpdatedAt: null,
    refreshRelayQueueStats: vi.fn().mockResolvedValue(null),
    roomEndpoints: [],
    profiles: [],
    activeProfileId: "default",
    securityPosture: null,
    refreshRelayDevices: vi.fn().mockResolvedValue([]),
    renameRelayDevice: vi.fn().mockResolvedValue(true),
    revokeRelayDevice: vi.fn().mockResolvedValue(true),
    requestHistorySync: vi.fn().mockResolvedValue(true),
    retryMessage: vi.fn().mockResolvedValue(undefined),
    retryIncomingFileDownload: vi.fn().mockResolvedValue(undefined),
    cancelFileTransfer: vi.fn(),
    clearPartial: vi.fn().mockResolvedValue(undefined),
    importOfflineEncryptedFile: vi.fn().mockResolvedValue(undefined),
    receivePaste: vi.fn().mockResolvedValue({
      addedCount: 0,
      duplicates: 0,
      noBlocks: false,
      progress: [],
      errors: [],
    }),
    exportFullBackup: vi.fn().mockResolvedValue("{}"),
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
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  attachmentInfoMock.mockResolvedValue({ exists: false, size: 0, verified: false } satisfies AttachmentInfo);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("transferCenter pure helpers", () => {
  it("formatMissingIndices 压缩连续块号并处理截断", () => {
    expect(formatMissingIndices([2, 4, 5, 6, 9, 5])).toBe("2、4–6、9");
    expect(formatMissingIndices([1, 3, 5, 7], 4, 2)).toBe("1、3 等（共缺 4 块）");
    expect(formatMissingIndices([], 3)).toBe("共 3 块（索引超出展示上限）");
    expect(formatMissingIndices([])).toBe("无");
  });

  it("parsePartialProgress 精确计算缺片编号并对损坏 JSON 如实报错（不虚报缺 0 块）", () => {
    const ok = parsePartialProgress({
      msgId: "ABCD1234",
      total: 6,
      received: JSON.stringify({ "1": "b64-1", "3": "b64-3", "6": "b64-6", "0": "bad", "99": "bad" }),
      contextContactId: 1,
      createdAt: 1000,
    });
    expect(ok.corruptReceivedJson).toBe(false);
    expect(ok.receivedCount).toBe(3);
    expect(ok.missingCount).toBe(3);
    expect(ok.missingIndices).toEqual([2, 4, 5]);

    const bad = parsePartialProgress({
      msgId: "CORRUPT1",
      total: 5,
      received: "{not-json",
      contextContactId: null,
      createdAt: 1000,
    });
    expect(bad.corruptReceivedJson).toBe(true);
    expect(bad.missingCount).toBe(5);
    expect(bad.missingIndices).toEqual([]);
  });

  it("buildTransferCenterSummary 整合 4 类任务、严格去重、不伪造 FileTransferState 缺片序号、准确判定本机原件", () => {
    const fRetrySaved = generateFileId();
    const sRetrySaved = "1".repeat(32);
    const fRetryMissing = generateFileId();
    const sRetryMissing = "2".repeat(32);
    const fCancelled = generateFileId();
    const sCancelled = "3".repeat(32);
    const fDlRetry = generateFileId();
    const sDlRetry = "4".repeat(32);
    const fReceiving = generateFileId();
    const sReceiving = "5".repeat(32);
    const fPendingAtt = generateFileId();
    const sPendingAtt = "6".repeat(32);
    const fSavedIn = generateFileId();
    const sSavedIn = "7".repeat(32);
    const fUnverifiedIn = generateFileId();
    const sUnverifiedIn = "8".repeat(32);

    const messages: Record<string, Message[]> = {
      "1": [
        makeMsg({
          id: 1,
          msgId: "OUT-FAIL-SAVED",
          status: "failed",
          body: makeAttachmentBody(fRetrySaved, { name: "saved.pdf", storageId: sRetrySaved }),
        }),
        makeMsg({
          id: 2,
          msgId: "OUT-FAIL-MISS",
          status: "failed",
          body: makeAttachmentBody(fRetryMissing, { name: "missing.pdf", storageId: sRetryMissing }),
        }),
        makeMsg({
          id: 3,
          msgId: "OUT-CANCELLED",
          status: "failed",
          body: makeAttachmentBody(fCancelled, { name: "cancel.pdf", storageId: sCancelled, cancelled: true }),
        }),
        makeMsg({
          id: 4,
          msgId: "OUT-QUEUED",
          status: "queued",
          blocks: ["BLK1"],
          body: "排队中的文本",
        }),
        makeMsg({
          id: 5,
          msgId: "IN-DL-RETRY",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fDlRetry, { name: "bypass.bin", storageId: sDlRetry }),
        }),
        makeMsg({
          id: 6,
          msgId: "IN-RECV",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fReceiving, { name: "chunked.zip", storageId: sReceiving }),
        }),
        makeMsg({
          id: 7,
          msgId: "IN-PLACEHOLDER",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fPendingAtt, {
            name: "old-device.jpg",
            storageId: sPendingAtt,
            syncedFromOtherDevice: true,
          }),
        }),
        makeMsg({
          id: 8,
          msgId: "IN-SAVED",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fSavedIn, { name: "ok.png", storageId: sSavedIn }),
        }),
        makeMsg({
          id: 9,
          msgId: "IN-UNVERIFIED",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fUnverifiedIn, { name: "bad.bin", storageId: sUnverifiedIn }),
        }),
      ],
    };

    const fileTransfers: Record<string, FileTransferState> = {
      [sDlRetry]: {
        fileId: fDlRetry,
        storageId: sDlRetry,
        contactId: 1,
        name: "bypass.bin",
        mime: "application/octet-stream",
        size: 8192,
        direction: "in",
        completedChunks: 1,
        totalChunks: 4,
        status: "error",
        canRetryDownload: true,
        error: "网络中断",
      },
      [sReceiving]: {
        fileId: fReceiving,
        storageId: sReceiving,
        contactId: 1,
        name: "chunked.zip",
        mime: "application/zip",
        size: 4096,
        direction: "in",
        completedChunks: 2,
        totalChunks: 5,
        status: "receiving",
      },
    };

    const partials: PartialMessage[] = [
      {
        msgId: "PARTIAL1",
        total: 5,
        received: JSON.stringify({ "1": "a", "4": "b" }),
        contextContactId: 1,
        createdAt: 5000,
      },
    ];

    const summary = buildTransferCenterSummary({
      messages,
      partials,
      fileTransfers,
      contacts: [{ id: 1, name: "张三", publicKey: "PUB", fingerprint: "b".repeat(40), verified: true, createdAt: 1 }],
      groups: [],
      probeReady: true,
      relayStatus: "online",
      probeMap: {
        [sRetrySaved]: { ok: true, info: { exists: true, size: 2048, verified: true } },
        [sRetryMissing]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sDlRetry]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sReceiving]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sPendingAtt]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sSavedIn]: { ok: true, info: { exists: true, size: 2048, verified: true } },
        [sUnverifiedIn]: { ok: true, info: { exists: true, size: 2048, verified: false } },
      },
    });

    // 取消的附件与已完整保存的入站附件不得出现；关联的 fileTransfer 不得重复成两张卡片
    expect(summary.items.some((i) => i.title === "cancel.pdf")).toBe(false);
    expect(summary.items.some((i) => i.title === "ok.png")).toBe(false);
    expect(summary.items.filter((i) => i.title === "bypass.bin")).toHaveLength(1);
    expect(summary.items.filter((i) => i.title === "chunked.zip")).toHaveLength(1);

    expect(summary.counts).toEqual({
      all: 8,
      retryable: 3, // saved.pdf, missing.pdf, bypass.bin
      missing_chunks: 2, // chunked.zip, PARTIAL1
      pending_import: 2, // old-device.jpg, bad.bin
      queued: 1, // 排队中的文本
    });
  });

  it("严格校验 verified===true 与摘要冲突，且显式 storageId 绝不跨槽关联 fileId 的传输状态", () => {
    const sharedFileId = generateFileId();
    const slotA = "1".repeat(32);
    const slotB = "2".repeat(32);
    const summary = buildTransferCenterSummary({
      messages: {
        "1": [
          makeMsg({
            id: 1,
            msgId: "M-UNVERIFIED-UNDEF",
            status: "failed",
            body: makeAttachmentBody(generateFileId(), { name: "undef.pdf", storageId: "3".repeat(32) }),
          }),
          makeMsg({
            id: 2,
            msgId: "M-CONFLICT",
            status: "failed",
            body: makeAttachmentBody(generateFileId(), { name: "conflict.pdf", storageId: "4".repeat(32), size: 2048 }),
          }),
          makeMsg({
            id: 3,
            msgId: "M-SLOT-A",
            status: "failed",
            body: makeAttachmentBody(sharedFileId, { name: "slot-a.pdf", storageId: slotA }),
          }),
        ],
      },
      partials: [],
      fileTransfers: {
        // 同 fileId 但属于另一槽位 slotB 的取消记录，不得屏蔽 slotA
        [sharedFileId]: {
          fileId: sharedFileId,
          storageId: slotB,
          contactId: 1,
          name: "slot-b.pdf",
          mime: "application/pdf",
          size: 2048,
          direction: "out",
          completedChunks: 0,
          totalChunks: 4,
          status: "cancelled",
        },
      },
      contacts: [{ id: 1, name: "张三", publicKey: "PUB", fingerprint: "b".repeat(40), verified: true, createdAt: 1 }],
      groups: [],
      probeReady: true,
      relayStatus: "online",
      probeMap: {
        ["3".repeat(32)]: { ok: true, info: { exists: true, size: 2048 } as unknown as AttachmentInfo },
        ["4".repeat(32)]: { ok: true, info: { exists: true, size: 2048, verified: true, plainSize: 999, sha256: "b".repeat(64), totalChunks: 4 } },
        [slotA]: { ok: true, info: { exists: true, size: 2048, verified: true, plainSize: 2048, sha256: "b".repeat(64), totalChunks: 4 } },
      },
    });

    const undefItem = summary.items.find((i) => i.title === "undef.pdf")!;
    expect(undefItem.originalState).toBe("unverified");
    expect(undefItem.canRetryMessage).toBe(false);

    const conflictItem = summary.items.find((i) => i.title === "conflict.pdf")!;
    expect(conflictItem.originalState).toBe("unverified");
    expect(conflictItem.originalLabel).toBe("原件校验冲突");
    expect(conflictItem.canRetryMessage).toBe(false);

    const slotAItem = summary.items.find((i) => i.title === "slot-a.pdf")!;
    expect(slotAItem.originalState).toBe("saved");
    expect(slotAItem.canRetryMessage).toBe(true);
  });

  it("占位原件区分可取回、取回失败、已取消取回与原消息 att.cancelled，超限及缺字段保守提示", () => {
    const mkPh = (
      id: number,
      fileId: string,
      storageId: string,
      name: string,
      opts?: { size?: number; totalChunks?: number; sha256?: string; cancelled?: boolean; channel?: Message["channel"] },
    ) =>
      makeMsg({
        id,
        msgId: `PH-${id}`,
        direction: "in",
        status: "sent",
        channel: opts?.channel ?? "relay",
        body: encodeAttachmentMessage({
          fileId,
          storageId,
          name,
          mime: "application/pdf",
          size: opts?.size ?? 1024 * 1024,
          sha256: opts?.sha256 ?? "c".repeat(64),
          totalChunks: opts?.totalChunks ?? 6,
          syncedFromOtherDevice: true,
          ...(opts?.cancelled ? { cancelled: true } : {}),
        }),
      });

    const fOk = generateFileId();
    const sOk = "1".repeat(32);
    const fFail = generateFileId();
    const sFail = "2".repeat(32);
    const fCancelFetch = generateFileId();
    const sCancelFetch = "3".repeat(32);
    const fCancelOrig = generateFileId();
    const sCancelOrig = "4".repeat(32);
    const fBig = generateFileId();
    const sBig = "5".repeat(32);
    const fUnknown = generateFileId();
    const sUnknown = "6".repeat(32);
    const fRoom = generateFileId();
    const sRoom = "7".repeat(32);

    const summary = buildTransferCenterSummary({
      messages: {
        "1": [
          mkPh(1, fOk, sOk, "ok-ph.pdf"),
          mkPh(2, fFail, sFail, "fail-ph.pdf"),
          mkPh(3, fCancelFetch, sCancelFetch, "cancel-fetch.pdf"),
          mkPh(4, fCancelOrig, sCancelOrig, "cancel-orig.pdf", { cancelled: true }),
          mkPh(5, fBig, sBig, "big-ph.pdf", { size: 17 * 1024 * 1024, totalChunks: 90 }),
          mkPh(6, fUnknown, sUnknown, "bad-meta.pdf", { sha256: "not-a-sha" }),
          mkPh(7, fRoom, sRoom, "room-ph.pdf", { channel: "room" }),
        ],
      },
      partials: [],
      fileTransfers: {
        [sFail]: {
          fileId: fFail,
          storageId: sFail,
          contactId: 1,
          name: "fail-ph.pdf",
          mime: "application/pdf",
          size: 1024 * 1024,
          direction: "in",
          completedChunks: 6,
          totalChunks: 6,
          status: "error",
          error: "网络超时",
        },
        [sCancelFetch]: {
          fileId: fCancelFetch,
          storageId: sCancelFetch,
          contactId: 1,
          name: "cancel-fetch.pdf",
          mime: "application/pdf",
          size: 1024 * 1024,
          direction: "in",
          completedChunks: 0,
          totalChunks: 6,
          status: "cancelled",
        },
      },
      contacts: [{ id: 1, name: "张三", publicKey: "PUB", fingerprint: "b".repeat(40), verified: true, createdAt: 1 }],
      groups: [],
      probeReady: true,
      relayStatus: "online",
      probeMap: {
        [sOk]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sFail]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sCancelFetch]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sCancelOrig]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sBig]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sUnknown]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sRoom]: { ok: true, info: { exists: false, size: 0, verified: false } },
      },
    });

    // 原消息明确 att.cancelled 绝不展示或引导取回
    expect(summary.items.some((i) => i.title === "cancel-orig.pdf")).toBe(false);

    const okItem = summary.items.find((i) => i.title === "ok-ph.pdf")!;
    expect(okItem.statusLabel).toBe("仅占位待补");
    expect(okItem.nextStep).toContain("16 MiB");
    expect(okItem.nextStep).toContain("批准");

    const failItem = summary.items.find((i) => i.title === "fail-ph.pdf")!;
    expect(failItem.statusLabel).toBe("取回失败");
    expect(failItem.statusTone).toBe("danger");
    expect(failItem.nextStep).toContain("重试取回");

    const cancelFetchItem = summary.items.find((i) => i.title === "cancel-fetch.pdf")!;
    expect(cancelFetchItem.statusLabel).toBe("已取消取回");
    expect(cancelFetchItem.statusTone).toBe("warn");
    expect(cancelFetchItem.nextStep).toContain("原消息未取消");
    expect(cancelFetchItem.nextStep).toContain("重试取回");

    const bigItem = summary.items.find((i) => i.title === "big-ph.pdf")!;
    expect(bigItem.nextStep).toContain("超过按需取回上限");
    expect(bigItem.nextStep).not.toContain("重试取回");

    const unknownItem = summary.items.find((i) => i.title === "bad-meta.pdf")!;
    expect(unknownItem.nextStep).toContain("无法判断是否支持");
    expect(unknownItem.nextStep).not.toContain("单独请求取回");

    const roomItem = summary.items.find((i) => i.title === "room-ph.pdf")!;
    expect(roomItem.nextStep).toContain("独立房间消息不支持");
  });

  it("双向同步占位：纳入 status=sent 且 direction=out 的占位附件，但不误列普通发出文件或已取消占位", () => {
    const fOutPh = generateFileId();
    const sOutPh = "8".repeat(32);
    const fOutNormal = generateFileId();
    const sOutNormal = "9".repeat(32);
    const fOutCancelledPh = generateFileId();
    const sOutCancelledPh = "a".repeat(32);

    const summary = buildTransferCenterSummary({
      messages: {
        "1": [
          makeMsg({
            id: 1,
            msgId: "OUT-SYNC-PH",
            direction: "out",
            status: "sent",
            body: makeAttachmentBody(fOutPh, { name: "out-ph.pdf", storageId: sOutPh, syncedFromOtherDevice: true }),
          }),
          makeMsg({
            id: 2,
            msgId: "OUT-NORMAL",
            direction: "out",
            status: "sent",
            body: makeAttachmentBody(fOutNormal, { name: "out-normal.pdf", storageId: sOutNormal }),
          }),
          makeMsg({
            id: 3,
            msgId: "OUT-CANCEL-PH",
            direction: "out",
            status: "sent",
            body: makeAttachmentBody(fOutCancelledPh, {
              name: "out-cancel-ph.pdf",
              storageId: sOutCancelledPh,
              syncedFromOtherDevice: true,
              cancelled: true,
            }),
          }),
        ],
      },
      partials: [],
      fileTransfers: {},
      contacts: [{ id: 1, name: "张三", publicKey: "PUB", fingerprint: "b".repeat(40), verified: true, createdAt: 1 }],
      groups: [],
      probeReady: true,
      relayStatus: "online",
      probeMap: {
        [sOutPh]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sOutNormal]: { ok: true, info: { exists: false, size: 0, verified: false } },
        [sOutCancelledPh]: { ok: true, info: { exists: false, size: 0, verified: false } },
      },
    });

    expect(summary.items).toHaveLength(1);
    expect(summary.items[0].title).toBe("out-ph.pdf");
    expect(summary.items[0].category).toBe("pending_import");
    expect(summary.items[0].statusLabel).toBe("仅占位待补");
    expect(summary.items[0].nextStep).toContain("16 MiB");
    expect(summary.items.some((i) => i.title === "out-normal.pdf")).toBe(false);
    expect(summary.items.some((i) => i.title === "out-cancel-ph.pdf")).toBe(false);
  });

  it("formatRelayQueueSummary 如实格式化服务端队列统计", () => {
    expect(formatRelayQueueSummary(null)).toBeNull();
    expect(
      formatRelayQueueSummary({ count: 3, maxCount: 200, bytes: 1024, maxBytes: 1024 * 1024 }),
    ).toBe("中继离线队列：3 / 200 条 · 1.0 KB / 1.00 MB");
  });
});

describe("TransferCenter & SettingsView integration", () => {
  it("渲染 4 类任务、精确缺片号与原件状态，并复用 retryMessage / retryIncomingFileDownload / cancelFileTransfer / clearPartial / receivePaste", async () => {
    const fSaved = generateFileId();
    const sSaved = "a".repeat(32);
    const fMiss = generateFileId();
    const sMiss = "b".repeat(32);
    const fDl = generateFileId();
    const sDl = "c".repeat(32);
    const fRecv = generateFileId();
    const sRecv = "d".repeat(32);

    attachmentInfoMock.mockImplementation(async (sid: string) => {
      if (sid === sSaved) return { exists: true, size: 1000, verified: true };
      return { exists: false, size: 0, verified: false };
    });

    const retryMessage = vi.fn().mockResolvedValue(undefined);
    const retryIncomingFileDownload = vi.fn().mockResolvedValue(undefined);
    const cancelFileTransfer = vi.fn();
    const clearPartial = vi.fn().mockResolvedValue(undefined);
    const receivePaste = vi.fn().mockResolvedValue({
      addedCount: 0,
      duplicates: 0,
      noBlocks: false,
      progress: [{ msgId: "P1", have: 3, total: 4, missing: [2], corrupt: [] }],
      errors: [],
    });
    const refreshRelayQueueStats = vi.fn().mockResolvedValue(null);

    const outSavedMsg = makeMsg({
      id: 1,
      msgId: "M-SAVED",
      status: "failed",
      body: makeAttachmentBody(fSaved, { name: "ok-retry.pdf", storageId: sSaved }),
    });
    const outMissMsg = makeMsg({
      id: 2,
      msgId: "M-MISS",
      status: "failed",
      body: makeAttachmentBody(fMiss, { name: "no-copy.pdf", storageId: sMiss }),
    });

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        relayQueueStats: { count: 2, maxCount: 100, bytes: 2048, maxBytes: 1024 * 1024 },
        messages: {
          "1": [
            outSavedMsg,
            outMissMsg,
            makeMsg({ id: 3, msgId: "M-Q", status: "queued", blocks: ["B1"], body: "排队中测试消息" }),
          ],
        },
        partials: [
          {
            msgId: "P1",
            total: 4,
            received: JSON.stringify({ "1": "x", "4": "y" }),
            contextContactId: 1,
            createdAt: 1000,
          },
        ],
        fileTransfers: {
          [sDl]: {
            fileId: fDl,
            storageId: sDl,
            contactId: 1,
            name: "dl-fail.bin",
            mime: "application/octet-stream",
            size: 1024,
            direction: "in",
            completedChunks: 1,
            totalChunks: 3,
            status: "error",
            canRetryDownload: true,
          },
          [sRecv]: {
            fileId: fRecv,
            storageId: sRecv,
            contactId: 1,
            name: "recv-now.zip",
            mime: "application/zip",
            size: 4096,
            direction: "in",
            completedChunks: 1,
            totalChunks: 4,
            status: "receiving",
          },
        },
        retryMessage,
        retryIncomingFileDownload,
        cancelFileTransfer,
        clearPartial,
        receivePaste,
        refreshRelayQueueStats,
      }) as unknown as ReturnType<typeof useStore>,
    );

    render(<TransferCenter />);
    await waitFor(() =>
      expect(screen.getByText("ok-retry.pdf").closest("li")?.textContent).toContain("本机有原件"),
    );

    expect(screen.getByTestId("tc-relay-queue-bar").textContent).toContain("中继离线队列：2 / 100 条");

    // 有原件的失败附件可以重试；无原件的失败附件不可重试并明确提示
    const savedRow = screen.getByText("ok-retry.pdf").closest("li")!;
    const missRow = screen.getByText("no-copy.pdf").closest("li")!;
    expect(within(missRow).getByTestId("tc-original-badge").textContent).toBe("本机无原件");
    expect(within(missRow).queryByRole("button", { name: "重试发送" })).toBeNull();
    fireEvent.click(within(savedRow).getByRole("button", { name: "重试发送" }));
    await waitFor(() => expect(retryMessage).toHaveBeenCalledWith(outSavedMsg));

    // PGB1 下载失败可重试下载
    const dlRow = screen.getByText("dl-fail.bin").closest("li")!;
    expect(within(dlRow).getByTestId("tc-missing-summary").textContent).toContain("未记录具体缺片序号");
    fireEvent.click(within(dlRow).getByRole("button", { name: "重试下载" }));
    await waitFor(() => expect(retryIncomingFileDownload).toHaveBeenCalledWith(sDl));

    // 接收中分片可取消
    const recvRow = screen.getByText("recv-now.zip").closest("li")!;
    fireEvent.click(within(recvRow).getByRole("button", { name: "取消传输" }));
    expect(cancelFileTransfer).toHaveBeenCalledWith(sRecv);

    // 文本分片明确展示精确缺片号，支持去补片 & 二次确认放弃分片
    const partialRow = screen.getByText("未完成密文 P1").closest("li")!;
    expect(within(partialRow).getByTestId("tc-missing-summary").textContent).toContain("缺第 2–3 块");
    fireEvent.click(within(partialRow).getByRole("button", { name: "去补片" }));
    expect(screen.getByTestId("tc-paste-target-hint").textContent).toContain("P1");
    fireEvent.change(screen.getByLabelText("粘贴密文块（支持补齐缺失分片）"), {
      target: { value: "-----BEGIN PIGEON MESSAGE-----\nBLOCK\n-----END PIGEON MESSAGE-----" },
    });
    fireEvent.click(screen.getByRole("button", { name: "识别并导入" }));
    await waitFor(() => expect(receivePaste).toHaveBeenCalled());
    expect(screen.getByTestId("tc-import-feedback").textContent).toContain("仍缺第 2 块");

    fireEvent.click(within(partialRow).getByRole("button", { name: "放弃分片" }));
    const dialog = screen.getByRole("dialog", { name: "放弃这条未完成的密文分片？" });
    fireEvent.click(within(dialog).getByRole("button", { name: "确认放弃" }));
    await waitFor(() => expect(clearPartial).toHaveBeenCalledWith("P1"));

    // 刷新状态复用 refreshRelayQueueStats
    fireEvent.click(screen.getByTestId("tc-refresh-btn"));
    await waitFor(() => expect(refreshRelayQueueStats).toHaveBeenCalled());
  });

  it("原件查询异常时拒绝虚报可重试或已保存，并支持选择离线加密文件导入", async () => {
    const fErr = generateFileId();
    const sErr = "e".repeat(32);
    attachmentInfoMock.mockRejectedValue(new Error("disk io failed"));
    const importOfflineEncryptedFile = vi.fn().mockResolvedValue(undefined);

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages: {
          "1": [
            makeMsg({
              id: 10,
              msgId: "M-IO-ERR",
              status: "failed",
              body: makeAttachmentBody(fErr, { name: "io-err.pdf", storageId: sErr }),
            }),
          ],
        },
        importOfflineEncryptedFile,
      }) as unknown as ReturnType<typeof useStore>,
    );

    render(<TransferCenter />);
    await waitFor(() =>
      expect(screen.getByText("io-err.pdf").closest("li")?.textContent).toContain("原件查询失败"),
    );
    const errRow = screen.getByText("io-err.pdf").closest("li")!;
    expect(within(errRow).queryByRole("button", { name: "重试发送" })).toBeNull();

    fireEvent.click(screen.getByTestId("tc-toggle-import-btn"));
    const fileInput = screen.getByLabelText("选择离线加密文件") as HTMLInputElement;
    expect(fileInput.hidden).toBe(true);
    const file = new File(["PF1"], "clip.pigeon-file", { type: "application/octet-stream" });
    fireEvent.change(fileInput, { target: { files: [file] } });
    await waitFor(() => expect(importOfflineEncryptedFile).toHaveBeenCalledWith(file, null));
    expect(screen.getByTestId("tc-import-feedback").textContent).toContain("clip.pigeon-file");
  });

  it.each([true, false])("设置页直达传输中心，保留换机清单、移交焦点并遵守减少动态效果 (%s)", async (reduce) => {
    vi.stubGlobal("matchMedia", (query: string) => ({
      matches: reduce && query === "(prefers-reduced-motion: reduce)",
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    }));
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        partials: [
          {
            msgId: "P9",
            total: 3,
            received: JSON.stringify({ "2": "only-2" }),
            contextContactId: 1,
            createdAt: 1000,
          },
        ],
      }) as unknown as ReturnType<typeof useStore>,
    );

    render(<SettingsView initialTab="advanced" />);
    const section = document.getElementById("transfer-center-section")!;
    const scroll = vi.fn();
    section.scrollIntoView = scroll;
    fireEvent.click(screen.getByRole("button", { name: "打开离线与传输中心" }));
    await waitFor(() => expect(scroll).toHaveBeenCalledWith({ behavior: reduce ? "auto" : "smooth", block: "start" }));
    expect(document.activeElement).toBe(screen.getByRole("region", { name: "离线与传输中心" }));
    const filters = within(screen.getByRole("group", { name: "传输任务筛选" }));
    expect(filters.getByRole("button", { name: /全部/, pressed: true })).toBeTruthy();
    fireEvent.click(filters.getByRole("button", { name: /待补分片/, pressed: false }));
    expect(filters.getByRole("button", { name: /待补分片/, pressed: true })).toBeTruthy();
    expect(filters.getAllByRole("button", { pressed: true })).toHaveLength(1);
    expect(screen.getByTestId("migration-post-import-checklist")).toBeTruthy();
    expect(screen.getByTestId("transfer-center")).toBeTruthy();
    expect(screen.getByText("未完成密文 P9").closest("li")?.textContent).toContain("缺第 1、3 块");
    // 不增加多余「同步历史记录」或「移除」按钮（仅保留 1 台离线设备对应的「移除」）
    expect(screen.queryAllByRole("button", { name: /同步历史记录/ })).toHaveLength(0);
    expect(screen.getAllByRole("button", { name: "移除" })).toHaveLength(1);
  });

  it("TransferCenter 仅在 active 时探测，并在相关传输进入 ready 终态后重新探测", async () => {
    const fileId = generateFileId();
    const slot = "f".repeat(32);
    const messages = {
      "1": [
        makeMsg({
          id: 20,
          msgId: "M-ACTIVE",
          direction: "in",
          status: "sent",
          body: makeAttachmentBody(fileId, { name: "late.bin", storageId: slot }),
        }),
      ],
    };

    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        fileTransfers: {
          [slot]: {
            fileId,
            storageId: slot,
            contactId: 1,
            name: "late.bin",
            mime: "application/octet-stream",
            size: 2048,
            direction: "in",
            completedChunks: 1,
            totalChunks: 4,
            status: "receiving",
          },
        },
      }) as unknown as ReturnType<typeof useStore>,
    );

    const { rerender } = render(<TransferCenter active={false} />);
    await new Promise((r) => setTimeout(r, 20));
    expect(attachmentInfoMock).not.toHaveBeenCalled();

    rerender(<TransferCenter active />);
    await waitFor(() => expect(attachmentInfoMock).toHaveBeenCalledTimes(1));

    attachmentInfoMock.mockResolvedValue({
      exists: true,
      size: 2048,
      verified: true,
      plainSize: 2048,
      sha256: "b".repeat(64),
      totalChunks: 4,
    } satisfies AttachmentInfo);
    vi.mocked(useStore).mockReturnValue(
      makeBaseStore({
        messages,
        fileTransfers: {
          [slot]: {
            fileId,
            storageId: slot,
            contactId: 1,
            name: "late.bin",
            mime: "application/octet-stream",
            size: 2048,
            direction: "in",
            completedChunks: 4,
            totalChunks: 4,
            status: "ready",
          },
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<TransferCenter active />);
    await waitFor(() => expect(attachmentInfoMock).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("late.bin")).toBeNull());
  });
});
