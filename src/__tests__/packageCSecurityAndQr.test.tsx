// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { encodeQrMatrix, qrMatrixToSvgPath } from "../lib/qrcode";
import { buildRelayInvite, parseRelayInvite } from "../lib/roomInvite";
import {
  buildBundle,
  bundleInviteIdentityHash,
  createKeyring,
  protectKeyringWebCrypto,
  rotateKeyring,
  unb64,
  unprotectKeyringWebCrypto,
} from "../lib/bundle";
import { openSealV2, sealPaddingTargetBytes, sealV2 } from "../lib/seal";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import JoinRoomModal from "../components/JoinRoomModal";
import ServerModal from "../components/ServerModal";
import SettingsView from "../components/SettingsView";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

class FakeRelaySocket implements WebSocketLike {
  static last: FakeRelaySocket | null = null;
  url: string;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url = "") {
    this.url = url;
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

  it("enforces strict single-device online WFS auto-rotation, prunes expired retiring subkeys, verifies inviter bundleHash, and renders QR + UnifiedPush UI", async () => {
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

    // Backdate stored keyring's kem.createdAt & setting by 9 days to simulate aged prekey
    const nineDaysAgo = Date.now() - 9 * 86_400_000;
    const rawPq = mock.db.identity!.pqKeys!;
    const krAged = await unprotectKeyringWebCrypto(rawPq, pass);
    krAged.createdAt = nineDaysAgo;
    krAged.kem.createdAt = nineDaysAgo;
    mock.db.identity!.pqKeys = await protectKeyringWebCrypto(krAged, pass);
    mock.db.settings.set("pigeon_prekey_last_rotated_at_v1", String(nineDaysAgo));

    // 1. Offline / no-relay unlock MUST NOT auto-rotate (prevents backup-import / serverless multi-device lockout!)
    act(() => store.lock());
    await act(async () => {
      await store.unlock(pass);
    });
    await new Promise((r) => setTimeout(r, 1500));
    expect(store.prekeyGen).toBe(1);

    // 2. Legacy relay (device_sync_enabled: false, device_count: 0) MUST NOT auto-rotate
    act(() => {
      store.connectRelay("wss://relay.example");
    });
    const wsLegacy = FakeRelaySocket.last!;
    await act(async () => {
      wsLegacy.emit({ type: "hello", server_name: "LegacyRelay", nonce: "nc0" });
      await waitFor(() => expect(wsLegacy.sent.some((f) => f.type === "auth")).toBe(true));
      wsLegacy.emit({
        type: "auth_ok",
        token: "tok_c0",
        queued: 0,
        device_sync_enabled: false,
        device_count: 0,
        push_wakeup_enabled: false,
        push_enabled: false,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));
    await new Promise((r) => setTimeout(r, 1500));
    expect(store.prekeyGen).toBe(1);

    // 3. Modern relay confirming single-device (device_sync_enabled: true, device_count: 1) DOES auto-rotate (gen 1 -> 2)
    act(() => {
      store.disconnectRelay();
      store.connectRelay("wss://relay.example");
    });
    const ws = FakeRelaySocket.last!;
    await act(async () => {
      ws.emit({ type: "hello", server_name: "QrRelay", nonce: "nc1" });
      await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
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
    await waitFor(() => expect(store.prekeyGen).toBe(2), { timeout: 5000 });

    // 4. True WFS expired retiring subkey pruning: after grace window expires, pruneExpiredRetiringKeys scrubs old secret WITHOUT bumping gen!
    const krBeforePrune = await unprotectKeyringWebCrypto(mock.db.identity!.pqKeys!, pass);
    expect(krBeforePrune.kemRetiring).not.toBeNull();
    expect(krBeforePrune.kemRetiringList?.length).toBe(1);
    const prunedOk = await act(async () => {
      return await store.pruneExpiredRetiringKeys!(Date.now() + 30 * 86_400_000);
    });
    expect(prunedOk).toBe(true);
    expect(store.prekeyGen).toBe(2); // gen unchanged!
    const krAfterPrune = await unprotectKeyringWebCrypto(mock.db.identity!.pqKeys!, pass);
    expect(krAfterPrune.kemRetiring).toBeNull();
    expect(krAfterPrune.kemRetiringList).toEqual([]);

    // 5. Open ServerModal -> QR invite card renders cleanly at 208px
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Probe ui="server" />
      </StoreProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "邀请二维码" }));
    expect(screen.getByTestId("relay-qr-card")).toBeTruthy();
    const qrImg = screen.getByRole("img", { name: "私人中继配网二维码" });
    expect(qrImg.getAttribute("width")).toBe("208");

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

    // 6. When relay reports multi-device (device_count = 2) with aged kemCreatedAt, auto-rotation MUST pause safely
    const tenDaysAgo = Date.now() - 10 * 86_400_000;
    const krMultiAged = await unprotectKeyringWebCrypto(mock.db.identity!.pqKeys!, pass);
    krMultiAged.kem.createdAt = tenDaysAgo;
    mock.db.identity!.pqKeys = await protectKeyringWebCrypto(krMultiAged, pass);
    mock.db.settings.set("pigeon_prekey_last_rotated_at_v1", String(tenDaysAgo));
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

    // 7. Inviter f + bh verification (C-2): signature-independent invite identity hash survives re-signing
    // AND prekey rotation (gen 1 -> gen 2), while fail-closed rejecting tampered PQ identity keys!
    const bobPgp = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    const bobKr = createKeyring();
    const bobFpr = bobPgp.fingerprint.toLowerCase();
    const { bundlePgpBindingPayload } = await import("../lib/bundle");
    const bobSig1 = await pgp.signDetachedWithPrivateKeyB64(
      bundlePgpBindingPayload({
        v: 2,
        pgpFpr: bobFpr,
        edPk: bobKr.edPk,
        mldsaPk: bobKr.mldsaPk,
        kemPk: bobKr.kem.pk,
        xPk: bobKr.kem.xPk,
        gen: 1,
      }),
      bobPgp.privateKey,
      pass,
    );
    const bobBundle1 = buildBundle({
      pgpPublic: bobPgp.publicKey,
      pgpFpr: bobFpr,
      pgpSig: bobSig1,
      gen: 1,
      keyring: bobKr,
    });
    const bobKr2 = rotateKeyring(bobKr, 14, Date.now());
    const bobSig2 = await pgp.signDetachedWithPrivateKeyB64(
      bundlePgpBindingPayload({
        v: 2,
        pgpFpr: bobFpr,
        edPk: bobKr2.edPk,
        mldsaPk: bobKr2.mldsaPk,
        kemPk: bobKr2.kem.pk,
        xPk: bobKr2.kem.xPk,
        gen: 2,
      }),
      bobPgp.privateKey,
      pass,
    );
    const bobBundle2 = buildBundle({
      pgpPublic: bobPgp.publicKey,
      pgpFpr: bobFpr,
      pgpSig: bobSig2,
      gen: 2,
      keyring: bobKr2,
    });
    const bobRealHash = bundleInviteIdentityHash(bobBundle1);
    expect(bundleInviteIdentityHash(bobBundle2)).toBe(bobRealHash);
    const bobBundle2Json = JSON.stringify(bobBundle2);

    // 7a. Tampered bundleHash -> MUST reject and NOT add Bob
    act(() => {
      store.disconnectRelay();
      store.connectRelay("wss://relay.example", "", {
        inviterFpr: bobFpr,
        expectedBundleHash: "0".repeat(64),
      });
    });
    const wsTamper = FakeRelaySocket.last!;
    await act(async () => {
      wsTamper.emit({ type: "hello", server_name: "QrRelay", nonce: "nc3" });
      await waitFor(() => expect(wsTamper.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
      wsTamper.emit({ type: "auth_ok", token: "tok_c3", queued: 0, device_sync_enabled: true, device_count: 2 });
      await waitFor(() => expect(wsTamper.sent.some((f) => f.type === "key_lookup")).toBe(true));
      wsTamper.emit({ type: "key", fingerprint: bobFpr, public_key: bobPgp.publicKey, bundle: bobBundle2Json });
    });
    await new Promise((r) => setTimeout(r, 300));
    expect(store.contacts.some((c) => (c.fingerprint ?? "").toLowerCase() === bobFpr)).toBe(false);

    // 7b. Matching signature-independent bh verifies & adds Bob cleanly EVEN AFTER Bob rotated gen 1->2 & re-signed!
    act(() => {
      store.disconnectRelay();
      store.connectRelay("wss://relay.example", "", {
        inviterFpr: bobFpr,
        expectedBundleHash: bobRealHash,
      });
    });
    const wsGood = FakeRelaySocket.last!;
    await act(async () => {
      wsGood.emit({ type: "hello", server_name: "QrRelay", nonce: "nc4" });
      await waitFor(() => expect(wsGood.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
      wsGood.emit({ type: "auth_ok", token: "tok_c4", queued: 0, device_sync_enabled: true, device_count: 2 });
      await waitFor(() => expect(wsGood.sent.some((f) => f.type === "key_lookup")).toBe(true));
      wsGood.emit({ type: "key", fingerprint: bobFpr, public_key: bobPgp.publicKey, bundle: bobBundle2Json });
    });
    await waitFor(() => expect(store.contacts.some((c) => (c.fingerprint ?? "").toLowerCase() === bobFpr)).toBe(true), {
      timeout: 5000,
    });

    // 8. I-1: JoinRoomModal preserves inviterFpr & expectedBundleHash when pasting pigeon://relay invite
    // First verify offline push-webhook update syncs on reconnect EVEN WHEN server still reports push_enabled: true (for old URL),
    // AND dead endpoint auto-cleared on server (push_enabled: false for previously synced relay) stops re-upload loop!
    const url1 = "https://api.day.app/old-key";
    const url2 = "https://up.example.org/UP?token=new-endpoint";
    await act(async () => {
      const savePromise = store.savePushWebhook!(url1, "bark");
      await waitFor(() => expect(wsGood.sent.some((f) => f.type === "set_push_webhook")).toBe(true));
      const f1 = wsGood.sent.find((f) => f.type === "set_push_webhook")!;
      wsGood.emit({ type: "push_webhook_ok", req_id: f1.req_id, enabled: true, kind: "bark" });
      expect((await savePromise).ok).toBe(true);
    });
    // Go offline and update push config to URL_2 (UnifiedPush)
    act(() => store.disconnectRelay());
    await act(async () => {
      expect((await store.savePushWebhook!(url2, "unifiedpush")).ok).toBe(true);
    });
    // Reconnect to same relay while server still reports push_enabled: true (stale URL_1) -> MUST upload URL_2!
    act(() => store.connectRelay("wss://relay.example"));
    const wsPushEdit = FakeRelaySocket.last!;
    await act(async () => {
      wsPushEdit.emit({ type: "hello", server_name: "QrRelay", nonce: "nc_push1" });
      await waitFor(() => expect(wsPushEdit.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
      wsPushEdit.emit({
        type: "auth_ok",
        token: "tok_push1",
        queued: 0,
        device_sync_enabled: true,
        device_count: 2,
        push_wakeup_enabled: true,
        push_enabled: true,
        push_kind: "bark",
      });
      await waitFor(() =>
        expect(
          wsPushEdit.sent.some((f) => f.type === "set_push_webhook" && f.url === url2 && f.kind === "unifiedpush"),
        ).toBe(true),
      );
      const f2 = wsPushEdit.sent.find((f) => f.type === "set_push_webhook" && f.url === url2)!;
      wsPushEdit.emit({ type: "push_webhook_ok", req_id: f2.req_id, enabled: true, kind: "unifiedpush" });
    });
    await new Promise((r) => setTimeout(r, 80));
    // Reconnect after server auto-cleared dead 404/410 endpoint (push_enabled: false for already-synced relay) -> MUST clear locally & NOT re-upload!
    act(() => store.disconnectRelay());
    act(() => store.connectRelay("wss://relay.example"));
    const wsPushGone = FakeRelaySocket.last!;
    await act(async () => {
      wsPushGone.emit({ type: "hello", server_name: "QrRelay", nonce: "nc_push2" });
      await waitFor(() => expect(wsPushGone.sent.some((f) => f.type === "auth" || f.type === "resume")).toBe(true));
      wsPushGone.emit({
        type: "auth_ok",
        token: "tok_push2",
        queued: 0,
        device_sync_enabled: true,
        device_count: 2,
        push_wakeup_enabled: true,
        push_enabled: false,
      });
    });
    await waitFor(() => expect(store.pushWebhookUrl).toBe(""));
    expect(wsPushGone.sent.some((f) => f.type === "set_push_webhook")).toBe(false);

    const carolFpr = "c".repeat(40);
    const joinInvite = buildRelayInvite({
      url: "https://join-relay.example",
      secret: "join-sec",
      inviterFpr: carolFpr,
      bundleHash: "d".repeat(64),
    });
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <JoinRoomModal onClose={() => {}} />
      </StoreProvider>,
    );
    const addrInput = screen.getByPlaceholderText(/pigeon:\/\/relay|pigeon:\/\/room|https:\/\//i);
    fireEvent.change(addrInput, { target: { value: joinInvite } });
    fireEvent.click(screen.getByRole("button", { name: /连接|加入/ }));
    const wsJoin = FakeRelaySocket.last!;
    expect(wsJoin.url).toContain("join-relay.example");
    await act(async () => {
      wsJoin.emit({ type: "hello", server_name: "JoinRelay", nonce: "nc5" });
      await waitFor(() => expect(wsJoin.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
      wsJoin.emit({ type: "auth_ok", token: "tok_c5", queued: 0, device_sync_enabled: true, device_count: 2 });
    });
    // Must send key_lookup for Carol (proving inviterFpr survived JoinRoomModal paste!)
    await waitFor(() =>
      expect(wsJoin.sent.some((f) => f.type === "key_lookup" && f.fingerprint === carolFpr)).toBe(true),
    );
  }, 45000);

  it("I-2/I-3: concurrent RelayClient.keyLookupOnce waiters stay isolated (early timeout never drops active waiter or leaks to onKey)", async () => {
    const alice = await pgp.generateIdentity({ name: "WaiterAlice", email: "w@example.org", passphrase: "waiter-pass-1" });
    await pgp.unlockIdentity(alice.privateKey, "waiter-pass-1");
    const onKeyCalls: Array<{ fpr: string; handledByWaiter?: boolean }> = [];
    let activeSock: FakeRelaySocket | null = null;
    const client = new RelayClient({
      socketFactory: (u) => {
        activeSock = new FakeRelaySocket(u);
        return activeSock as unknown as WebSocketLike;
      },
      handlers: {
        onKey: (fpr, _pk, _b, handledByWaiter) => onKeyCalls.push({ fpr, handledByWaiter }),
      },
      identity: {
        getPgpPublicKey: () => alice.publicKey,
        getBundle: () => null,
        getFingerprint: () => alice.fingerprint,
        canSign: () => true,
      },
      getToken: () => "tok_waiter",
      setToken: () => {},
    });
    client.connect("wss://waiter.example");
    await waitFor(() => expect(activeSock).toBeTruthy());
    activeSock!.emit({ type: "hello", server_name: "W", nonce: "nw1" });
    await waitFor(() => expect(activeSock!.sent.some((f) => f.type === "resume" || f.type === "auth")).toBe(true));
    activeSock!.emit({ type: "auth_ok", token: "tok_waiter", queued: 0 });
    await waitFor(() => expect(client.status).toBe("online"));

    const targetFpr = "b".repeat(40);
    const p1 = client.keyLookupOnce(targetFpr, 30);
    const p2 = client.keyLookupOnce(targetFpr, 2000);
    expect(await p1).toBeNull();
    activeSock!.emit({ type: "key", fingerprint: targetFpr, public_key: "PUB_B", bundle: null });
    expect(await p2).toBe("PUB_B");
    expect(onKeyCalls).toEqual([{ fpr: targetFpr, handledByWaiter: true }]);
    client.disconnect();
  });
});
