// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { encodeQrMatrix, qrMatrixToSvgPath } from "../lib/qrcode";
import { buildRelayInvite, parseRelayInvite } from "../lib/roomInvite";
import { createKeyring, buildBundle, unb64 } from "../lib/bundle";
import { openSealV2, sealPaddingTargetBytes, sealV2 } from "../lib/seal";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import type { WebSocketLike } from "../lib/relay";
import ServerModal from "../components/ServerModal";
import SettingsView from "../components/SettingsView";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

class FakeRelaySocket implements WebSocketLike {
  static last: FakeRelaySocket | null = null;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor() {
    FakeRelaySocket.last = this;
  }
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

beforeEach(() => {
  mock = createMockTauriDb();
  localStorage.clear();
  sessionStorage.clear();
  FakeRelaySocket.last = null;
});

afterEach(async () => {
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Package C2 — PigeonSeal v2 bucket padding (backward compatible)", () => {
  it("pads inner JSON to fixed 512 / 2048 / 8192 byte tiers and decrypts identically to unpadded", () => {
    expect(sealPaddingTargetBytes(30)).toBe(512);
    expect(sealPaddingTargetBytes(490)).toBe(512);
    expect(sealPaddingTargetBytes(510)).toBe(2048);
    expect(sealPaddingTargetBytes(3000)).toBe(8192);
    expect(sealPaddingTargetBytes(70_000)).toBeNull();

    const now = 1_700_000_000_000;
    const aKr = createKeyring();
    const bKr = createKeyring();
    const aFpr = "a".repeat(40);
    const bFpr = "b".repeat(40);
    const bBundle = buildBundle({ pgpPublic: "PGP-B", keyring: bKr });

    const sShort = sealV2("hi", { fpr: aFpr, keyring: aKr }, [{ fpr: bFpr, bundle: bBundle }], {
      nowMs: now + 10,
      padBucket: true,
    });
    const sMed = sealV2("x".repeat(300), { fpr: aFpr, keyring: aKr }, [{ fpr: bFpr, bundle: bBundle }], {
      nowMs: now + 10,
      padBucket: true,
    });
    const sTier2 = sealV2("y".repeat(600), { fpr: aFpr, keyring: aKr }, [{ fpr: bFpr, bundle: bBundle }], {
      nowMs: now + 10,
      padBucket: true,
    });

    expect(unb64(sShort.ct).byteLength).toBe(512 + 16);
    expect(unb64(sMed.ct).byteLength).toBe(512 + 16);
    expect(unb64(sTier2.ct).byteLength).toBe(2048 + 16);

    const oShort = openSealV2(sShort, { fpr: bFpr, keyring: bKr }, { edPk: aKr.edPk, mldsaPk: aKr.mldsaPk });
    expect(oShort.text).toBe("hi");
    expect(oShort.sigOk).toBe(true);
    const oTier2 = openSealV2(sTier2, { fpr: bFpr, keyring: bKr }, { edPk: aKr.edPk, mldsaPk: aKr.mldsaPk });
    expect(oTier2.text).toBe("y".repeat(600));
    expect(oTier2.sigOk).toBe(true);
  });
});

describe("Package C3 — Zero-dependency QR Code SVG encoder & compact relay+identity invite", () => {
  it("encodes valid QR matrices with finder patterns and roundtrips inviterFpr + bundleHash in pigeon://relay invites", () => {
    const fpr = "c".repeat(40);
    const bh = "d".repeat(64);
    const invite = buildRelayInvite({
      url: "https://relay.example.workers.dev",
      secret: "sec-999",
      name: "密鸽私有节点",
      inviterFpr: fpr,
      bundleHash: bh,
    });
    expect(invite).toContain(`f=${fpr}`);
    expect(invite).toContain(`bh=${bh}`);

    const parsed = parseRelayInvite(invite);
    expect(parsed).toEqual({
      url: "https://relay.example.workers.dev",
      secret: "sec-999",
      name: "密鸽私有节点",
      inviterFpr: fpr,
      bundleHash: bh,
    });

    // Rejects malformed f/bh cleanly without breaking legacy invite parsing
    const legacy = parseRelayInvite("pigeon://relay?url=https%3A%2F%2Frelay.example.workers.dev&f=bad&bh=short");
    expect(legacy.inviterFpr).toBeUndefined();
    expect(legacy.bundleHash).toBeUndefined();

    const qr = encodeQrMatrix(invite);
    expect(qr.size).toBe(qr.version * 4 + 17);
    // Top-left 7x7 finder outer border checks
    expect(qr.modules[0]).toBe(true);
    expect(qr.modules[6]).toBe(true);
    expect(qr.modules[qr.size + 1]).toBe(false);
    expect(qr.modules[2 * qr.size + 2]).toBe(true);

    const svg = qrMatrixToSvgPath(qr, 4);
    expect(svg.viewBoxSize).toBe(qr.size + 8);
    expect(svg.pathD.startsWith("M4,4")).toBe(true);

    expect(() => encodeQrMatrix("x".repeat(800))).toThrow(/容量上限/);
  });
});

describe("Package C1, C3 & C4 — Auto prekey rotation (single vs multi-device), QR modal & UnifiedPush settings", () => {
  const pass = "PkgC-Pass#2026";
  let store: ReturnType<typeof useStore>;
  function Probe({ ui }: { ui?: "server" | "settings" }) {
    store = useStore();
    if (!store.unlocked) return null;
    if (ui === "server") return <ServerModal onClose={() => {}} />;
    if (ui === "settings") return <SettingsView initialTab="advanced" />;
    return null;
  }

  it("auto-rotates expired prekeys in single-device mode, renders QR invite card, and exposes UnifiedPush + WFS controls", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket);

    const { rerender } = render(
      <StoreProvider allowInsecureRoomUrls>
        <Probe />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });
    expect(store.prekeyGen).toBe(1);

    // Simulate last rotation was 9 days ago -> unlock triggers automatic Windowed Forward Secrecy rotation (gen 1 -> 2)
    mock.db.settings.set("pigeon_prekey_last_rotated_at_v1", String(Date.now() - 9 * 86_400_000));
    act(() => store.lock());
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.prekeyGen).toBe(2), { timeout: 5000 });

    // Connect online and open ServerModal -> render QR invite SVG card
    act(() => {
      store.connectRelay("wss://relay.example");
    });
    const ws = FakeRelaySocket.last!;
    await act(async () => {
      ws.emit({ type: "hello", server_name: "QrRelay", nonce: "nc1" });
      await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
      ws.emit({
        type: "auth_ok",
        token: "tok_c1",
        queued: 0,
        device_sync_enabled: true,
        device_count: 1,
        push_wakeup_enabled: true,
        push_enabled: false,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));

    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Probe ui="server" />
      </StoreProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "邀请二维码" }));
    expect(screen.getByTestId("relay-qr-card")).toBeTruthy();
    expect(screen.getByRole("img", { name: "私人中继配网二维码" })).toBeTruthy();

    // Open SettingsView advanced tab -> check Windowed Forward Secrecy & Bucket Padding controls
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Probe ui="settings" />
      </StoreProvider>,
    );
    expect(screen.getByLabelText("自动轮换封装预钥周期")).toBeTruthy();
    expect(screen.getByLabelText("过期旧预钥宽限期")).toBeTruthy();
    expect(screen.getByLabelText("PigeonSeal v2 分档随机填充（512 B / 2 KiB / 8 KiB）")).toBeTruthy();

    // Switch to security tab -> check UnifiedPush protocol option exists
    fireEvent.click(screen.getByRole("tab", { name: "锁定与数据保护" }));
    const kindSelect = screen.getByLabelText("离线唤醒推送协议") as HTMLSelectElement;
    expect([...kindSelect.options].map((o) => o.value)).toContain("unifiedpush");

    // C-P1-01: When relay is configured and reports multi-device (device_count = 2), auto-rotation MUST pause safely
    mock.db.settings.set("pigeon_prekey_last_rotated_at_v1", String(Date.now() - 10 * 86_400_000));
    act(() => store.lock());
    await act(async () => {
      await store.unlock(pass);
    });
    const wsMulti = FakeRelaySocket.last!;
    await act(async () => {
      wsMulti.emit({ type: "hello", server_name: "QrRelay", nonce: "nc2" });
      await waitFor(() => expect(wsMulti.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
      wsMulti.emit({
        type: "auth_ok",
        token: "tok_c2",
        queued: 0,
        device_sync_enabled: true,
        device_count: 2,
        push_wakeup_enabled: true,
        push_enabled: false,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));
    await new Promise((r) => setTimeout(r, 1500));
    expect(store.prekeyGen).toBe(2); // Did NOT auto-rotate to gen 3 while 2 devices are registered
  }, 30000);
});
