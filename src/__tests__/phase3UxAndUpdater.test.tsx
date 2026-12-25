// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { installVisualViewportSync } from "../lib/viewport";
import {
  GENERIC_NOTIFICATION_BODY,
  GENERIC_NOTIFICATION_TITLE,
  notifyNewEncryptedMessage,
  resetNotificationDebounceForTests,
} from "../lib/notifications";
import {
  canAdvanceToRead,
  encodeReadReceiptPayload,
  looksLikeReadReceiptPayload,
  parseReadReceiptPayload,
} from "../lib/readReceipts";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import ChatView from "../components/ChatView";
import MessageBubble from "../components/MessageBubble";
import SettingsView from "../components/SettingsView";
import UpdatePanel from "../components/UpdatePanel";
import { useStore } from "../lib/store";
import { DEFAULT_SETTINGS, type Contact, type Group, type Message } from "../lib/types";

vi.mock("../lib/store", () => ({
  StoreProvider: ({ children }: React.PropsWithChildren) => children,
  useStore: vi.fn(),
}));

vi.mock("../lib/platform", async (original) => ({
  ...(await original<typeof import("../lib/platform")>()),
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  saveTextFile: vi.fn().mockResolvedValue(null),
}));

function makeStore(overrides: Record<string, unknown> = {}) {
  return {
    ready: true,
    unlocked: true,
    identity: {
      name: "Alice",
      email: "a@example.org",
      fingerprint: "a".repeat(40),
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\na\n-----END PGP PUBLIC KEY BLOCK-----",
      privateKey: "",
      hasPassphrase: true,
      curve: "curve25519",
      createdAt: 1000,
    },
    contacts: [
      {
        id: 1,
        name: "Bob",
        fingerprint: "b".repeat(40),
        publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nb\n-----END PGP PUBLIC KEY BLOCK-----",
        verified: true,
        createdAt: 1000,
      },
    ] as Contact[],
    groups: [] as Group[],
    messages: {},
    partials: [],
    onlineFprs: [],
    roomEndpoints: [],
    roomRuntimes: {},
    fileTransfers: {},
    relayStatus: "online",
    relayUrl: "wss://relay.example",
    relaySecret: "",
    relayDeviceSyncEnabled: true,
    relayDeviceCount: 1,
    relayDevices: [],
    refreshRelayDevices: vi.fn().mockResolvedValue([]),
    refreshSecurityPosture: vi.fn().mockResolvedValue(null),
    deviceId: "dev_phase3_01",
    deviceName: "Phase3Mac",
    pushWebhookUrl: "",
    pushWebhookKind: "bark",
    pushWakeupSupported: true,
    pushWakeupEnabledOnServer: false,
    savePushWebhook: vi.fn().mockResolvedValue({ ok: true, enabled: true, kind: "bark" }),
    settings: { ...DEFAULT_SETTINGS },
    setSetting: vi.fn().mockResolvedValue(undefined),
    wipeProtection: { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 },
    view: null,
    setView: vi.fn(),
    toast: vi.fn(),
    toasts: [],
    pqFpr: "p".repeat(64),
    endpointForContact: () => undefined,
    endpointsForContact: () => [],
    endpointForGroup: () => undefined,
    contactSecurity: () => ({ pqFpr: "q".repeat(64), pqAnchor: null, legacy: false, chain: null, revoked: null }),
    sendMessage: vi.fn(),
    sendGroupMessage: vi.fn(),
    sendFile: vi.fn(),
    importOfflineEncryptedFile: vi.fn(),
    receivePaste: vi.fn(),
    retryMessage: vi.fn(),
    clearPartial: vi.fn(),
    reconnectRoomEndpoint: vi.fn(),
    cancelFileTransfer: vi.fn(),
    saveAttachmentFile: vi.fn(),
    loadAttachmentPreviewUrl: vi.fn(),
    updates: {
      platform: { os: "macos", arch: "aarch64", browser: false },
      loading: false,
      release: undefined,
      newer: undefined,
      error: undefined,
      waiting: undefined,
      badge: false,
      download: { status: "idle", downloaded: 0, total: 0 },
      check: vi.fn(),
      downloadAsset: vi.fn(),
      cancelDownload: vi.fn(),
      installDownloaded: vi.fn().mockResolvedValue(undefined),
      apply: vi.fn(),
      reset: vi.fn(),
    },
    ...overrides,
  };
}

beforeEach(() => {
  resetNotificationDebounceForTests();
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Phase 3 Pillar 1 — VisualViewport IME anti-occlusion", () => {
  it("syncs --vvh, --kb-inset, data-keyboard-open and resets scrollTop on iOS offsetTop > 0", () => {
    const listeners = new Map<string, Set<() => void>>();
    const vv = {
      height: 800,
      offsetTop: 0,
      addEventListener: (ev: string, fn: () => void) => {
        if (!listeners.has(ev)) listeners.set(ev, new Set());
        listeners.get(ev)!.add(fn);
      },
      removeEventListener: (ev: string, fn: () => void) => {
        listeners.get(ev)?.delete(fn);
      },
    };
    const scrollTo = vi.fn();
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 844 });
    Object.defineProperty(window, "visualViewport", { configurable: true, value: vv });
    vi.stubGlobal("scrollTo", scrollTo);

    const events: Event[] = [];
    const onResize = (e: Event) => events.push(e);
    window.addEventListener("pigeon:viewport-resize", onResize);

    const cleanupSync = installVisualViewportSync();
    expect(document.documentElement.style.getPropertyValue("--vvh")).toBe("800px");
    expect(document.documentElement.dataset.keyboardOpen).toBe("false");

    // Soft keyboard opens with iOS offsetTop shift
    vv.height = 480;
    vv.offsetTop = 24;
    for (const fn of listeners.get("resize") ?? []) fn();
    expect(document.documentElement.style.getPropertyValue("--vvh")).toBe("480px");
    expect(document.documentElement.style.getPropertyValue("--kb-inset")).toBe("340px");
    expect(document.documentElement.dataset.keyboardOpen).toBe("true");
    expect(scrollTo).toHaveBeenCalledWith(0, 0);
    expect(events.length).toBeGreaterThanOrEqual(2);

    cleanupSync();
    window.removeEventListener("pigeon:viewport-resize", onResize);
  });
});

describe("Phase 3 Pillar 2 — Zero-plaintext notifications & push webhook", () => {
  it("always sends generic title/body, obeys lock/enabled/2s debounce, and never leaks plaintext", async () => {
    const sender = vi.fn().mockResolvedValue(true);
    // Locked -> suppressed
    expect(await notifyNewEncryptedMessage({ convKey: "chat:1", enabled: true, unlocked: false, isActiveOpen: false, nativeSend: sender, nowMs: 1000 })).toBe(false);
    // Disabled -> suppressed
    expect(await notifyNewEncryptedMessage({ convKey: "chat:1", enabled: false, unlocked: true, isActiveOpen: false, nativeSend: sender, nowMs: 1000 })).toBe(false);
    // Background / non-active -> fires strictly generic text
    expect(await notifyNewEncryptedMessage({ convKey: "chat:1", enabled: true, unlocked: true, isActiveOpen: false, nativeSend: sender, nowMs: 1000 })).toBe(true);
    expect(sender).toHaveBeenCalledWith(GENERIC_NOTIFICATION_TITLE, GENERIC_NOTIFICATION_BODY);
    // Debounce within 2s on same conversation
    expect(await notifyNewEncryptedMessage({ convKey: "chat:1", enabled: true, unlocked: true, isActiveOpen: false, nativeSend: sender, nowMs: 2500 })).toBe(false);
    // Fires again after 2s
    expect(await notifyNewEncryptedMessage({ convKey: "chat:1", enabled: true, unlocked: true, isActiveOpen: false, nativeSend: sender, nowMs: 3100 })).toBe(true);
    expect(sender).toHaveBeenCalledTimes(2);
  });

  it("RelayClient.setPushWebhook correlates req_id and detects unsupported older relays", async () => {
    let ws!: WebSocketLike;
    const sent: Array<Record<string, unknown>> = [];
    const client = new RelayClient({
      handlers: {},
      identity: {
        getPgpPublicKey: () => "PK",
        getBundle: () => null,
        getFingerprint: () => "a".repeat(40),
        canSign: () => true,
      },
      getToken: () => "tok",
      setToken: () => {},
      socketFactory: () => {
        ws = {
          send: (d) => { sent.push(JSON.parse(d)); },
          close: () => {},
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
        };
        return ws;
      },
    });
    client.connect("wss://relay.example");
    ws.onmessage?.({ data: JSON.stringify({ type: "hello", server_name: "R", nonce: "n1" }) });
    ws.onmessage?.({ data: JSON.stringify({ type: "auth_ok", token: "tok", push_wakeup_enabled: true, push_enabled: false }) });

    const p1 = client.setPushWebhook("https://api.day.app/k", "bark");
    const req1 = sent.find((f) => f.type === "set_push_webhook")!;
    ws.onmessage?.({ data: JSON.stringify({ type: "push_webhook_ok", req_id: req1.req_id, enabled: true, kind: "bark" }) });
    expect(await p1).toEqual({ ok: true, enabled: true, kind: "bark" });

    const p2 = client.setPushWebhook("https://ntfy.example/t", "ntfy");
    const req2 = sent.filter((f) => f.type === "set_push_webhook")[1];
    ws.onmessage?.({ data: JSON.stringify({ type: "error", code: "bad_frame", message: "unknown variant `set_push_webhook`", op: "set_push_webhook", req_id: req2.req_id }) });
    expect(await p2).toMatchObject({ ok: false, unsupported: true });
  });

  it("SettingsView saves push webhook and notification/read-receipt toggles", async () => {
    const savePushWebhook = vi.fn().mockResolvedValue({ ok: true, enabled: true, kind: "ntfy" });
    const setSetting = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(makeStore({ savePushWebhook, setSetting }) as unknown as ReturnType<typeof useStore>);
    render(<SettingsView initialTab="security" />);

    fireEvent.click(screen.getByLabelText("端到端加密已读回执"));
    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("readReceipts", false));

    fireEvent.change(screen.getByLabelText("离线唤醒推送协议"), { target: { value: "ntfy" } });
    fireEvent.change(screen.getByPlaceholderText("https://ntfy.sh/your-secret-topic"), {
      target: { value: "https://ntfy.example/mytopic" },
    });
    fireEvent.click(screen.getByRole("button", { name: "保存并同步" }));
    await waitFor(() => expect(savePushWebhook).toHaveBeenCalledWith("https://ntfy.example/mytopic", "ntfy"));
  });
});

describe("Phase 3 Pillar 3 — Signal E2EE read receipts & mutual opt-in", () => {
  it("validates payload bounds and enforces strictly monotonic status advancement", () => {
    const encoded = encodeReadReceiptPayload(["m1", "m1", "m2"], 1700000000000);
    expect(looksLikeReadReceiptPayload(encoded)).toBe(true);
    expect(parseReadReceiptPayload(encoded)).toEqual({
      kind: "pigeon-read-receipt",
      v: 1,
      msgIds: ["m1", "m2"],
      readAt: 1700000000000,
    });
    // Reject > 64 IDs
    const tooMany = JSON.stringify({
      kind: "pigeon-read-receipt",
      v: 1,
      msgIds: Array.from({ length: 65 }, (_, i) => `m${i}`),
      readAt: 1,
    });
    expect(parseReadReceiptPayload(tooMany)).toBeNull();
    // Strictly monotonic
    expect(canAdvanceToRead("queued")).toBe(true);
    expect(canAdvanceToRead("sent")).toBe(true);
    expect(canAdvanceToRead("read")).toBe(false);
    expect(canAdvanceToRead("failed")).toBe(false);
    expect(canAdvanceToRead("partial")).toBe(false);
    expect(canAdvanceToRead("local")).toBe(false);
  });

  it("renders tinted double-check when readReceipts enabled and muted sent double-check when disabled", () => {
    const readMsg: Message = {
      id: 1,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: "你好",
      msgId: "m1",
      blocks: ["blk1"],
      signatureOk: true,
      status: "read",
      senderFpr: "a".repeat(40),
      createdAt: 1700000000000,
    };

    vi.mocked(useStore).mockReturnValue(makeStore({ settings: { ...DEFAULT_SETTINGS, readReceipts: true } }) as unknown as ReturnType<typeof useStore>);
    const { rerender, container } = render(<MessageBubble message={readMsg} isDirectChat />);
    const meta1 = container.querySelector(".bubble-inline-meta")!;
    expect(within(meta1 as HTMLElement).getByLabelText("对方已读").className).toContain("receipt-read");

    // Signal mutual rule: readReceipts === false masks "read" as muted "已发送"
    vi.mocked(useStore).mockReturnValue(makeStore({ settings: { ...DEFAULT_SETTINGS, readReceipts: false } }) as unknown as ReturnType<typeof useStore>);
    rerender(<MessageBubble message={readMsg} isDirectChat />);
    const meta2 = container.querySelector(".bubble-inline-meta")!;
    expect(within(meta2 as HTMLElement).getByLabelText("已发送").className).not.toContain("receipt-read");
    expect(within(meta2 as HTMLElement).queryByLabelText("对方已读")).toBeNull();

    // Compact ciphertext toggle still present
    expect(container.querySelector(".cipher-toggle")).toBeTruthy();
  });
});

describe("Phase 3 Pillar 4 — Header presence disambiguation", () => {
  it("shows green dot only for peer online, muted dot for peer offline, and lock icon for transport", () => {
    const contact: Contact = {
      id: 1,
      name: "Bob",
      fingerprint: "b".repeat(40),
      publicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nb\n-----END PGP PUBLIC KEY BLOCK-----",
      verified: true,
      createdAt: 1000,
    };
    vi.mocked(useStore).mockReturnValue(makeStore({ onlineFprs: [contact.fingerprint!] }) as unknown as ReturnType<typeof useStore>);
    const { rerender, container } = render(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const chOnline = container.querySelector(".chat-channel")!;
    expect(chOnline.querySelector(".dot")?.getAttribute("data-status")).toBe("online");
    expect(chOnline.textContent).toContain("在线");
    expect(chOnline.querySelector(".channel-lock-icon")).toBeTruthy();

    vi.mocked(useStore).mockReturnValue(makeStore({ onlineFprs: [] }) as unknown as ReturnType<typeof useStore>);
    rerender(<ChatView contact={contact} input="" setInput={vi.fn()} />);
    const chOffline = container.querySelector(".chat-channel")!;
    expect(chOffline.querySelector(".dot")?.getAttribute("data-status")).toBe("offline");
    expect(chOffline.textContent).toContain("离线");
    expect(chOffline.querySelector(".channel-lock-icon")).toBeTruthy();
  });

  it("shows lock icon and online count (no dot) on group header", () => {
    const group: Group = {
      id: "g_abc123",
      name: "核心群",
      creator: "a".repeat(40),
      members: ["a".repeat(40), "b".repeat(40), "c".repeat(40)],
      createdAt: 1000,
    };
    vi.mocked(useStore).mockReturnValue(makeStore({ onlineFprs: ["b".repeat(40)] }) as unknown as ReturnType<typeof useStore>);
    const { container } = render(<ChatView group={group} input="" setInput={vi.fn()} />);
    const chGroup = container.querySelector(".chat-channel")!;
    expect(chGroup.querySelector(".dot")).toBeNull();
    expect(chGroup.querySelector(".channel-lock-icon")).toBeTruthy();
    expect(chGroup.textContent).toContain("1 人在线");
  });
});

describe("Phase 3 Pillar 5 — In-app verified updater UI", () => {
  const assetUrl = "https://github.com/EventHorizonXT/pigeon/releases/download/v27.2.1/Pigeon_v27.2.1_macos_arm64.dmg";
  const sha = "b".repeat(64);
  const newerRelease = {
    version: "27.2.1",
    tag: "v27.2.1",
    url: "https://github.com/EventHorizonXT/pigeon/releases/tag/v27.2.1",
    date: "2026-12-28",
    notes: "更新说明",
    assets: [{ name: "Pigeon_v27.2.1_macos_arm64.dmg", size: 4096, url: assetUrl, sha256: sha }],
  };

  it("renders route selector, progress bar, route badge, cancel button, and verified install badge on native macOS", async () => {
    const downloadAsset = vi.fn();
    const cancelDownload = vi.fn();
    const installDownloaded = vi.fn().mockResolvedValue(undefined);
    const setSetting = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        setSetting,
        updates: {
          platform: { os: "macos", arch: "aarch64", browser: false },
          release: newerRelease,
          newer: newerRelease,
          badge: true,
          download: {
            status: "downloading",
            assetName: "Pigeon_v27.2.1_macos_arm64.dmg",
            route: "ghproxy.net",
            downloaded: 2048,
            total: 4096,
            note: "gh-proxy.com 校验未通过或下载失败，已丢弃临时文件并切换下一线路",
          },
          check: vi.fn(),
          downloadAsset,
          cancelDownload,
          installDownloaded,
          apply: vi.fn(),
          reset: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    const { rerender } = render(<UpdatePanel />);
    const routeSelect = screen.getByLabelText("安装包下载线路") as HTMLSelectElement;
    expect(routeSelect.value).toBe("gh-proxy.com");
    expect([...routeSelect.options].map((o) => o.value)).toEqual(["gh-proxy.com", "ghproxy.net", "github"]);
    fireEvent.change(routeSelect, { target: { value: "ghproxy.net" } });
    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("updateDownloadMode", "ghproxy.net"));
    fireEvent.change(routeSelect, { target: { value: "github" } });
    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("updateDownloadMode", "github"));
    expect(screen.getByText("ghproxy.net 加速", { selector: ".update-route-badge" })).toBeTruthy();
    expect(screen.getByRole("progressbar")).toBeTruthy();
    expect(screen.getByText(/已丢弃临时文件并切换下一线路/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "取消下载" }));
    expect(cancelDownload).toHaveBeenCalledTimes(1);

    vi.mocked(useStore).mockReturnValue(
      makeStore({
        updates: {
          platform: { os: "macos", arch: "aarch64", browser: false },
          release: newerRelease,
          newer: newerRelease,
          badge: true,
          download: {
            status: "verified",
            assetName: "Pigeon_v27.2.1_macos_arm64.dmg",
            route: "ghproxy.net",
            downloaded: 4096,
            total: 4096,
            result: { path: "/tmp/updates/p.dmg", sha256: sha, size: 4096, route: "ghproxy.net", verified: true },
          },
          check: vi.fn(),
          downloadAsset,
          cancelDownload,
          installDownloaded,
          apply: vi.fn(),
          reset: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    rerender(<UpdatePanel />);
    expect(screen.getByText("SHA-256 本地校验通过（未被篡改）")).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "立即安装" }));
    });
    expect(installDownloaded).toHaveBeenCalledTimes(1);
  });

  it("keeps external browser download for unsigned iOS .ipa", () => {
    const iosRelease = {
      ...newerRelease,
      assets: [{
        name: "Pigeon_v27.2.1_ios_arm64_unsigned.ipa",
        size: 4096,
        url: "https://github.com/EventHorizonXT/pigeon/releases/download/v27.2.1/Pigeon_v27.2.1_ios_arm64_unsigned.ipa",
        sha256: sha,
      }],
    };
    vi.mocked(useStore).mockReturnValue(
      makeStore({
        updates: {
          platform: { os: "ios", arch: "aarch64", browser: false },
          release: iosRelease,
          newer: iosRelease,
          badge: true,
          download: { status: "idle", downloaded: 0, total: 0 },
          check: vi.fn(),
          downloadAsset: vi.fn(),
          cancelDownload: vi.fn(),
          installDownloaded: vi.fn(),
          apply: vi.fn(),
          reset: vi.fn(),
        },
      }) as unknown as ReturnType<typeof useStore>,
    );
    render(<UpdatePanel />);
    expect(screen.queryByLabelText("安装包下载线路")).toBeNull();
    expect(screen.getByRole("button", { name: "下载安装包" })).toBeTruthy();
    expect(screen.getByText(/AltStore/)).toBeTruthy();
  });
});
