// @vitest-environment jsdom
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import type {
  IncomingAttachmentFetchState,
  OutgoingAttachmentFetchState,
} from "../lib/historySync";
import type { FileTransferState, Message, RelayDeviceInfo } from "../lib/types";

const mockStore = vi.hoisted(() => ({
  value: {} as Record<string, unknown>,
}));

vi.mock("../lib/store", () => ({
  useStore: () => mockStore.value,
}));

vi.mock("../lib/db", () => ({
  tauri: {
    attachmentInfo: vi.fn(async () => ({
      exists: false,
      size: 0,
      verified: false,
      format: null,
      plainSize: null,
      sha256: null,
      totalChunks: null,
    })),
  },
}));

vi.mock("../lib/platform", () => ({
  copyText: vi.fn(),
  revokeTrackedPreviewUrl: vi.fn(),
}));

import MessageBubble from "../components/MessageBubble";
import HistorySyncModal from "../components/HistorySyncModal";
import { tauri } from "../lib/db";

const FILE_ID = "0123456789abcdef0123456789abcdef";
const SHA = "a".repeat(64);
const SID_A = "1".repeat(32);

function makePlaceholderMessage(overrides?: { cancelled?: boolean }): Message {
  return {
    id: 42,
    contactId: 1,
    groupId: null,
    direction: "in",
    body: encodeAttachmentMessage({
      fileId: FILE_ID,
      name: "contract.pdf",
      mime: "application/pdf",
      size: 2048,
      sha256: SHA,
      totalChunks: 1,
      syncedFromOtherDevice: true,
      ...(overrides?.cancelled ? { cancelled: true } : {}),
    }),
    msgId: "msg-42",
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: "b".repeat(40),
    createdAt: 1_700_000_000_000,
    channel: "relay",
  };
}

function baseStore(overrides?: Record<string, unknown>) {
  return {
    retryMessage: vi.fn(),
    retryIncomingFileDownload: vi.fn(),
    toast: vi.fn(),
    fileTransfers: {} as Record<string, FileTransferState>,
    cancelFileTransfer: vi.fn(),
    saveAttachmentFile: vi.fn(async () => "/tmp/contract.pdf"),
    loadAttachmentPreviewUrl: vi.fn(async () => null),
    identity: { name: "Me", fingerprint: "c".repeat(40) },
    settings: { readReceipts: true },
    relayDevices: [] as RelayDeviceInfo[],
    relayDeviceSyncEnabled: true,
    relayStatus: "online",
    incomingHistorySync: null,
    outgoingHistorySync: null,
    incomingAttachmentFetch: null as IncomingAttachmentFetchState | null,
    outgoingAttachmentFetch: null as OutgoingAttachmentFetchState | null,
    requestAttachmentFetch: vi.fn(async () => true),
    approveAttachmentFetch: vi.fn(async () => {}),
    rejectAttachmentFetch: vi.fn(async () => {}),
    cancelAttachmentFetch: vi.fn(async () => {}),
    dismissAttachmentFetchModal: vi.fn(),
    messages: {},
    ...overrides,
  };
}

afterEach(() => {
  cleanup();
});

describe("attachment fetch UI", () => {
  const current = { deviceId: "dev_self_0001", deviceName: "ThisMac", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: true };
  const old = { ...current, deviceId: "dev_old_0002", deviceName: "OldLaptop", isCurrent: false };

  it.each(["error", "cancelled"])("discovers the old device from chat after a dismissed %s fetch", async (status) => {
    const refresh = vi.fn(async () => [current, old]);
    const req = vi.fn(async () => true);
    mockStore.value = baseStore({
      refreshRelayDevices: refresh,
      requestAttachmentFetch: req,
      fileTransfers: { [FILE_ID]: { fileId: FILE_ID, status, direction: "in", error: "取回中断" } },
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    fireEvent.click(screen.getByTestId("att-fetch-request-btn"));
    await waitFor(() => expect(req).toHaveBeenCalledWith({
      messageId: 42, conversationKey: "1", targetDeviceId: old.deviceId, targetDeviceName: old.deviceName,
    }));
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("button", { name: "保存文件" })).toBeNull();
  });

  it("does not send to a cached device after lookup failure or after leaving chat", async () => {
    let resolve!: (rows: RelayDeviceInfo[]) => void;
    const lookup = new Promise<RelayDeviceInfo[]>((done) => { resolve = done; });
    const refresh = vi.fn(() => lookup).mockRejectedValueOnce(new Error("offline"));
    const req = vi.fn(async () => true);
    mockStore.value = baseStore({ relayDevices: [old], refreshRelayDevices: refresh, requestAttachmentFetch: req });
    const view = render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    fireEvent.click(screen.getByTestId("att-fetch-request-btn"));
    expect((await screen.findByTestId("att-fetch-local-notice")).textContent).toMatch(/刷新/);
    fireEvent.click(screen.getByTestId("att-fetch-request-btn"));
    expect(refresh).toHaveBeenCalledTimes(2);
    view.unmount();
    resolve([current, old]);
    await lookup;
    expect(req).not.toHaveBeenCalled();
  });

  it("does not show a local save action for a mismatched disk copy", async () => {
    vi.mocked(tauri.attachmentInfo).mockResolvedValueOnce({
      exists: true, size: 2048, verified: true, plainSize: 2048, sha256: "b".repeat(64), totalChunks: 1,
    });
    mockStore.value = baseStore();
    await React.act(async () => { render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />); });
    expect(screen.queryByRole("button", { name: "保存文件" })).toBeNull();
  });

  it("triggers fetch on single device, opens picker for multiple devices, and hides on cancelled placeholder", () => {
    const req = vi.fn(async () => true);
    mockStore.value = baseStore({
      relayDevices: [
        { deviceId: "dev_self_0001", deviceName: "ThisMac", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: true },
        { deviceId: "dev_old_0002", deviceName: "OldLaptop", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: false },
      ],
      requestAttachmentFetch: req,
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    expect(screen.queryByRole("button", { name: "保存文件" })).toBeNull();
    fireEvent.click(screen.getByTestId("att-fetch-request-btn"));
    expect(req).toHaveBeenCalledWith({
      messageId: 42,
      conversationKey: "1",
      targetDeviceId: "dev_old_0002",
      targetDeviceName: "OldLaptop",
    });

    cleanup();
    mockStore.value = baseStore({
      relayDevices: [
        { deviceId: "dev_old_0002", deviceName: "OldLaptop", online: true, createdAt: 1, lastSeenAt: 1, isCurrent: false },
        { deviceId: "dev_old_0003", deviceName: "OldPhone", online: false, createdAt: 1, lastSeenAt: 1, isCurrent: false },
      ],
      requestAttachmentFetch: req,
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    fireEvent.click(screen.getByTestId("att-fetch-request-btn"));
    expect(screen.getByTestId("att-fetch-device-picker")).toBeTruthy();
    expect(screen.getByRole("button", { name: "选择设备取回", expanded: true })).toBeTruthy();
    expect(screen.getByRole("button", { name: /请求取回.*OldLaptop.*在线/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /请求取回.*OldPhone.*离线/ })).toBeTruthy();

    cleanup();
    render(<MessageBubble message={makePlaceholderMessage({ cancelled: true })} isDirectChat />);
    expect(screen.queryByTestId("att-fetch-request-btn")).toBeNull();
    expect(screen.getByText("文件传输已取消")).toBeTruthy();
  });

  it("never shows save button while awaiting/receiving/verifying/error, shows retry on failure, and shows save when ready", () => {
    const req = vi.fn(async () => true);
    const baseOut: OutgoingAttachmentFetchState = {
      sessionId: SID_A,
      targetDeviceId: "dev_old_0002",
      targetDeviceName: "OldLaptop",
      pairCode: "123 456",
      expiresAt: Date.now() + 60_000,
      phase: "verifying",
      messageId: 42,
      conversationKey: "1",
      msgId: "msg-42",
      fileId: FILE_ID,
      storageId: FILE_ID,
      fileName: "contract.pdf",
      mime: "application/pdf",
      size: 2048,
      sha256: SHA,
      totalChunks: 1,
      receivedChunks: 1,
    };

    // Verifying state (even if transfer claims ready temporarily, fetchActive guard hides save button)
    mockStore.value = baseStore({
      outgoingAttachmentFetch: baseOut,
      fileTransfers: {
        [FILE_ID]: {
          fileId: FILE_ID,
          storageId: FILE_ID,
          name: "contract.pdf",
          mime: "application/pdf",
          size: 2048,
          direction: "in",
          completedChunks: 1,
          totalChunks: 1,
          stage: "verifying",
          status: "receiving",
        },
      },
      requestAttachmentFetch: req,
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    expect(screen.queryByRole("button", { name: "保存文件" })).toBeNull();

    // Denied state shows distinct message + retry button
    cleanup();
    mockStore.value = baseStore({
      outgoingAttachmentFetch: {
        ...baseOut,
        phase: "rejected",
        rejectReason: "denied",
        error: "旧设备拒绝发送该附件，可重新发起取回请求",
      },
      requestAttachmentFetch: req,
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    expect(screen.getByText("旧设备拒绝发送该附件，可重新发起取回请求")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "保存文件" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "重试取回" }));
    expect(req).toHaveBeenCalledTimes(1);

    // Verified ready state shows save button
    cleanup();
    mockStore.value = baseStore({
      outgoingAttachmentFetch: { ...baseOut, phase: "done" },
      fileTransfers: {
        [FILE_ID]: {
          fileId: FILE_ID,
          storageId: FILE_ID,
          name: "contract.pdf",
          mime: "application/pdf",
          size: 2048,
          direction: "in",
          completedChunks: 1,
          totalChunks: 1,
          stage: "ready",
          status: "ready",
        },
      },
    });
    render(<MessageBubble message={makePlaceholderMessage()} isDirectChat />);
    expect(screen.getByRole("button", { name: "保存文件" })).toBeTruthy();
  });

  it("binds HistorySyncModal attachment fetch actions to displayed sessionId", async () => {
    const approve = vi.fn(async () => {});
    const reject = vi.fn(async () => {});
    mockStore.value = baseStore({
      incomingAttachmentFetch: {
        sessionId: SID_A,
        requesterDeviceId: "dev_new_0001",
        requesterName: "NewPhone",
        pairCode: "654 321",
        expiresAt: Date.now() + 60_000,
        phase: "awaiting_approval",
        targetType: "dm",
        conversationLabel: "私聊：Alice",
        msgId: "msg-42",
        fileId: FILE_ID,
        fileName: "contract.pdf",
        mime: "application/pdf",
        size: 2048,
        sha256: SHA,
        totalChunks: 2,
        sentChunks: 0,
      },
      approveAttachmentFetch: approve,
      rejectAttachmentFetch: reject,
    });
    render(<HistorySyncModal />);
    expect(screen.getByTestId("att-fetch-pair-code-responder").textContent).toBe("654 321");
    expect(screen.getByTestId("att-fetch-scope-responder").textContent).toContain("contract.pdf");
    expect(screen.getByText(SHA)).toBeTruthy();
    expect(screen.getByRole("dialog").querySelectorAll(".primary")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "允许发送" }));
    await waitFor(() => expect(approve).toHaveBeenCalledWith(SID_A));
    const rejectBtn = screen.getByRole("button", { name: "拒绝" }) as HTMLButtonElement;
    await waitFor(() => expect(rejectBtn.disabled).toBe(false));
    fireEvent.click(rejectBtn);
    await waitFor(() => expect(reject).toHaveBeenCalledWith("denied", SID_A));

    cleanup();
    const dismiss = vi.fn();
    const req = vi.fn(async () => true);
    mockStore.value = baseStore({
      outgoingAttachmentFetch: {
        sessionId: SID_A,
        targetDeviceId: "dev_old_0002",
        targetDeviceName: "OldLaptop",
        pairCode: "654 321",
        expiresAt: Date.now() + 60_000,
        phase: "error",
        rejectReason: "offline",
        error: "目标设备已离线或已被移除，附件取回已中止，请确认在线后重试",
        messageId: 42,
        conversationKey: "1",
        msgId: "msg-42",
        fileId: FILE_ID,
        storageId: FILE_ID,
        fileName: "contract.pdf",
        mime: "application/pdf",
        size: 2048,
        sha256: SHA,
        totalChunks: 2,
        receivedChunks: 0,
      },
      dismissAttachmentFetchModal: dismiss,
      requestAttachmentFetch: req,
    });
    render(<HistorySyncModal />);
    expect(screen.getByTestId("att-fetch-offline-tip")).toBeTruthy();
    expect(screen.getByText(SHA)).toBeTruthy();
    expect(screen.getByRole("dialog").querySelectorAll(".primary")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "重试取回" }));
    expect(dismiss).toHaveBeenCalledWith("requester", SID_A);
    expect(req).toHaveBeenCalledTimes(1);
  });
});
