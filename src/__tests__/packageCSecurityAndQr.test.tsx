// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import * as openpgp from "openpgp";
import { encodeQrMatrix, qrMatrixToSvgPath } from "../lib/qrcode";
import { buildRelayInvite, parseRelayInvite } from "../lib/roomInvite";
import {
  buildBundle,
  bundleInviteIdentityHash,
  bundlePgpBindingPayload,
  createKeyring,
  protectKeyringWebCrypto,
  pruneExpiredRetiringEpochs,
  rotateKeyring,
  unb64,
  unprotectKeyringWebCrypto,
} from "../lib/bundle";
import { parseBlocks, assemble } from "../lib/envelope";
import { parseSeal } from "../lib/km";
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

  it("I-1 & M-3: refreshes rotated peer bundles before DM/group/file sends past grace period (preserving verified) and keeps QR identity checkbox accessible on overflow", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    const { rerender } = render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i1-m3-test-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });

    // Helper: create a standalone peer identity with gen-1 bundle, then rotate -> gen-2 & prune gen-1 (simulating day 22 past 14-day grace period!)
    const makeRotatedPeer = async (name: string, email: string) => {
      const generated = await openpgp.generateKey({
        type: "ecc",
        curve: "curve25519Legacy",
        userIDs: [{ name, email }],
        format: "armored",
      });
      const privKeyObj = await openpgp.readPrivateKey({ armoredKey: generated.privateKey });
      const fpr = privKeyObj.getFingerprint().toLowerCase();
      const pgpId = { publicKey: generated.publicKey, privateKey: generated.privateKey, fingerprint: fpr };
      const kr1 = createKeyring();
      const signBinding = async (kr: typeof kr1) => {
        const gen = kr.gen ?? 1;
        const payload = bundlePgpBindingPayload({
          v: 2,
          pgpFpr: fpr,
          edPk: kr.edPk,
          mldsaPk: kr.mldsaPk,
          kemPk: kr.kem.pk,
          xPk: kr.kem.xPk,
          gen,
        });
        const msg = await openpgp.createMessage({ binary: payload });
        const sigBin = await openpgp.sign({
          message: msg,
          signingKeys: privKeyObj,
          detached: true,
          format: "binary",
        });
        let binStr = "";
        for (const byte of sigBin as Uint8Array) binStr += String.fromCharCode(byte);
        return btoa(binStr);
      };
      const b1 = buildBundle({
        pgpPublic: pgpId.publicKey,
        pgpFpr: pgpId.fingerprint,
        pgpSig: await signBinding(kr1),
        keyring: kr1,
      });
      const kr2Full = rotateKeyring(kr1, 14);
      const kr2Pruned = pruneExpiredRetiringEpochs(kr2Full, Date.now() + 22 * 86_400_000)!;
      expect(kr2Pruned).toBeTruthy();
      const b2 = buildBundle({
        pgpPublic: pgpId.publicKey,
        pgpFpr: pgpId.fingerprint,
        pgpSig: await signBinding(kr2Pruned),
        keyring: kr2Pruned,
      });
      return { fpr, pgpId, kr1, kr2Pruned, b1, b2, signBinding };
    };

    const bob = await makeRotatedPeer("Bob", "b@example.org");
    const carol = await makeRotatedPeer("Carol", "c@example.org");

    // Baseline proof: encrypting with Bob's stale gen-1 bundle CANNOT be opened by Bob after gen-1 was pruned
    const aliceKrCheck = createKeyring();
    const staleSeal = sealV2("stale-msg", { fpr: "a".repeat(40), keyring: aliceKrCheck }, [{ fpr: bob.fpr, bundle: bob.b1 }]);
    expect(() =>
      openSealV2(staleSeal, { fpr: bob.fpr, keyring: bob.kr2Pruned }, { edPk: aliceKrCheck.edPk, mldsaPk: aliceKrCheck.mldsaPk }),
    ).toThrow();

    // Alice saves Bob & Carol at initial gen-1 (and marks Bob verified:true)
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(JSON.stringify(bob.b1), "Bob");
      await store.setContactVerified(bobContact.id, true);
      await store.addContactFromKey(JSON.stringify(carol.b1), "Carol");
    });
    expect(store.contacts.find((c) => c.id === bobContact.id)?.verified).toBe(true);

    const serverBundles = new Map<string, { pub: string; bundle: string }>([
      [bob.fpr, { pub: bob.pgpId.publicKey, bundle: JSON.stringify(bob.b2) }],
      [carol.fpr, { pub: carol.pgpId.publicKey, bundle: JSON.stringify(carol.b2) }],
    ]);

    const attachRelayResponder = (ws: FakeRelaySocket) => {
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const entry = serverBundles.get(String(frame.fingerprint).toLowerCase());
          ws.emit({
            type: "key",
            fingerprint: frame.fingerprint,
            public_key: entry?.pub ?? null,
            bundle: entry?.bundle ?? null,
          });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
    };

    const connectRelayWithSecret = async (secret: string, serverName: string) => {
      act(() => store.connectRelay("wss://relay-i1.example", secret));
      const ws = FakeRelaySocket.last!;
      attachRelayResponder(ws);
      await act(async () => {
        ws.emit({ type: "hello", server_name: serverName, nonce: `n_${secret.slice(0, 6)}` });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({ type: "auth_ok", token: "tok_i1", queued: 0, device_sync_enabled: true, device_count: 1 });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const ws1 = await connectRelayWithSecret("sec_i1_1", "RelayI1");
    const aliceBundleFrame = ws1.sent.find((f) => typeof f.bundle === "string" && f.bundle.length > 0);
    const aliceMeta = aliceBundleFrame ? JSON.parse(String(aliceBundleFrame.bundle)) : null;
    expect(aliceMeta?.edPk).toBeTruthy();
    expect(aliceMeta?.mldsaPk).toBeTruthy();

    // 1. DM: Alice sends to Bob (cached gen-1) -> pre-send key_lookup merges gen-2, preserves verified:true, Bob opens cleanly!
    ws1.sent.length = 0;
    await act(async () => {
      await store.sendMessage(bobContact, "day-22-dm");
    });
    expect(ws1.sent.some((f) => f.type === "key_lookup" && f.fingerprint === bob.fpr)).toBe(true);
    const updatedBob = store.contacts.find((c) => c.id === bobContact.id)!;
    expect(JSON.parse(updatedBob.publicKey!).gen).toBe(2);
    expect(updatedBob.verified).toBe(true);
    const dmSendFrame = ws1.sent.find((f) => f.type === "send" && f.to === bob.fpr)!;
    const dmAsm = assemble(parseBlocks((dmSendFrame.blocks as string[]).join("\n\n")).blocks);
    const dmOpened = openSealV2(parseSeal(dmAsm.binary!), { fpr: bob.fpr, keyring: bob.kr2Pruned }, {
      edPk: aliceMeta.edPk,
      mldsaPk: aliceMeta.mldsaPk,
    });
    expect(dmOpened.text).toBe("day-22-dm");

    // 2. Group: create relay group [Alice, Bob, Carol] -> sendGroupMessage refreshes Carol from gen-1 to gen-2 -> Carol opens cleanly!
    await act(async () => {
      ws1.emit({
        type: "group_state",
        group_id: "g_i1_test",
        name: "WFS Group",
        creator: store.identity!.fingerprint.toLowerCase(),
        members: [store.identity!.fingerprint.toLowerCase(), bob.fpr, carol.fpr],
      });
    });
    await waitFor(() => expect(store.groups.some((g) => g.id === "g_i1_test")).toBe(true));
    const grp = store.groups.find((g) => g.id === "g_i1_test")!;
    ws1.sent.length = 0;
    await act(async () => {
      await store.sendGroupMessage(grp, "day-22-group");
    });
    expect(ws1.sent.some((f) => f.type === "key_lookup" && f.fingerprint === carol.fpr)).toBe(true);
    const grpFrame = ws1.sent.find((f) => f.type === "send" && f.to === "g_i1_test")!;
    const grpAsm = assemble(parseBlocks((grpFrame.blocks as string[]).join("\n\n")).blocks);
    const carolOpened = openSealV2(parseSeal(grpAsm.binary!), { fpr: carol.fpr, keyring: carol.kr2Pruned }, {
      edPk: aliceMeta.edPk,
      mldsaPk: aliceMeta.mldsaPk,
    });
    expect(carolOpened.text).toBe("day-22-group");

    // 3. File: Bob rotates again to gen-3 & prunes gen-2 -> Alice reconnects -> sendFile refreshes Bob to gen-3 -> Bob decrypts file manifest!
    const kr3Full = rotateKeyring(bob.kr2Pruned, 14);
    const kr3Pruned = pruneExpiredRetiringEpochs(kr3Full, Date.now() + 45 * 86_400_000)!;
    const b3 = buildBundle({
      pgpPublic: bob.pgpId.publicKey,
      pgpFpr: bob.pgpId.fingerprint,
      pgpSig: await bob.signBinding(kr3Pruned),
      keyring: kr3Pruned,
    });
    serverBundles.set(bob.fpr, { pub: bob.pgpId.publicKey, bundle: JSON.stringify(b3) });

    // M-3 simultaneously: reconnect with 56x "鸽" name + 32-char secret so QR overflows when identity is attached
    const longName = "鸽".repeat(56);
    const secret32 = "s".repeat(32);
    const ws2 = await connectRelayWithSecret(secret32, longName);
    ws2.sent.length = 0;
    await act(async () => {
      await store.sendFile(
        { contact: bobContact },
        { name: "day45.txt", type: "text/plain", data: new TextEncoder().encode("fresh-gen3-file") },
      );
    });
    expect(ws2.sent.some((f) => f.type === "key_lookup" && f.fingerprint === bob.fpr)).toBe(true);
    const fileManifestFrame = ws2.sent.find((f) => f.type === "send" && f.to === bob.fpr)!;
    const fileAsm = assemble(parseBlocks((fileManifestFrame.blocks as string[]).join("\n\n")).blocks);
    const fileOpened = openSealV2(parseSeal(fileAsm.binary!), { fpr: bob.fpr, keyring: kr3Pruned }, {
      edPk: aliceMeta.edPk,
      mldsaPk: aliceMeta.mldsaPk,
    });
    expect(JSON.parse(fileOpened.text).name).toBe("day45.txt");

    // Passive forged key frame with different pqIdentityAnchor MUST be rejected (Bob stays at gen 3)
    const rogueKr = createKeyring();
    const rogueBundle = buildBundle({
      pgpPublic: bob.pgpId.publicKey,
      pgpFpr: bob.pgpId.fingerprint,
      gen: 99,
      keyring: rogueKr,
    });
    await act(async () => {
      ws2.emit({ type: "key", fingerprint: bob.fpr, public_key: bob.pgpId.publicKey, bundle: JSON.stringify(rogueBundle) });
    });
    await new Promise((r) => setTimeout(r, 60));
    expect(JSON.parse(store.contacts.find((c) => c.id === bobContact.id)!.publicKey!).gen).toBe(3);

    // M-3: ServerModal QR overflow keeps identity checkbox accessible so user can uncheck and recover QR!
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
        <ServerModal onClose={() => {}} />
      </StoreProvider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "邀请二维码" }));
    await screen.findByTestId("relay-qr-overflow");
    const checkbox = screen.getByLabelText("附带我的指纹与密钥束防篡改摘要") as HTMLInputElement;
    expect(checkbox.checked).toBe(true);
    fireEvent.click(checkbox);
    expect(checkbox.checked).toBe(false);
    const qrCard = await screen.findByTestId("relay-qr-card");
    expect(qrCard.querySelector("svg path")).toBeTruthy();
  }, 45000);

  it("I-1a: fails closed on tampered/unverified bundle (never caches ok:true), stale >=24h PQ contact lookup timeout/empty, and relay switch mid-lookup for DM and group", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i1a-fail-closed-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });

    const gen = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "Bob", email: "b@example.org" }],
      format: "armored",
    });
    const privKeyObj = await openpgp.readPrivateKey({ armoredKey: gen.privateKey });
    const bobFpr = privKeyObj.getFingerprint().toLowerCase();
    const kr1 = createKeyring();
    const signBinding = async (kr: typeof kr1) => {
      const payload = bundlePgpBindingPayload({
        v: 2,
        pgpFpr: bobFpr,
        edPk: kr.edPk,
        mldsaPk: kr.mldsaPk,
        kemPk: kr.kem.pk,
        xPk: kr.kem.xPk,
        gen: kr.gen ?? 1,
      });
      const msg = await openpgp.createMessage({ binary: payload });
      const sigBin = await openpgp.sign({ message: msg, signingKeys: privKeyObj, detached: true, format: "binary" });
      let binStr = "";
      for (const byte of sigBin as Uint8Array) binStr += String.fromCharCode(byte);
      return btoa(binStr);
    };
    const b1 = buildBundle({ pgpPublic: gen.publicKey, pgpFpr: bobFpr, pgpSig: await signBinding(kr1), keyring: kr1 });
    const kr2 = rotateKeyring(kr1, 14);
    const b2 = buildBundle({ pgpPublic: gen.publicKey, pgpFpr: bobFpr, pgpSig: await signBinding(kr2), keyring: kr2 });
    const rogueKr = createKeyring();
    const rogueBundle = buildBundle({ pgpPublic: gen.publicKey, pgpFpr: bobFpr, gen: 9, keyring: rogueKr });

    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(JSON.stringify(b1), "Bob");
    });

    type LookupMode = "rogue" | "valid_b2" | "stale_b1" | "empty" | "timeout" | "hold";
    let mode: LookupMode = "rogue";
    let lookupCalls = 0;

    const connectTo = async (wsUrl: string, tok: string) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          lookupCalls += 1;
          if (mode === "rogue") {
            ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: gen.publicKey, bundle: JSON.stringify(rogueBundle) });
          } else if (mode === "valid_b2") {
            ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: gen.publicKey, bundle: JSON.stringify(b2) });
          } else if (mode === "stale_b1") {
            ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: gen.publicKey, bundle: JSON.stringify(b1) });
          } else if (mode === "empty") {
            ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: null, bundle: null });
          }
          // "timeout" & "hold": deliberately do not reply
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      await act(async () => {
        ws.emit({ type: "hello", server_name: wsUrl, nonce: `n_${tok}` });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({ type: "auth_ok", token: tok, queued: 0 });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const ws1 = await connectTo("wss://relay-i1a-1.example", "tok1");
    ws1.sent.length = 0;

    // 1. Rogue/mismatched-anchor bundle -> MUST reject send & NOT cache ok:true!
    mode = "rogue";
    await expect(store.sendMessage(bobContact, "must-abort-rogue")).rejects.toThrow(/校验失败/);
    expect(ws1.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(lookupCalls).toBe(1);

    // Next attempt immediately re-queries key_lookup (proving failed merge was NOT cached as ok:true) and succeeds on valid gen-2!
    mode = "valid_b2";
    await act(async () => {
      await store.sendMessage(bobContact, "ok-after-valid");
    });
    expect(lookupCalls).toBe(2);
    expect(ws1.sent.filter((f) => f.type === "send")).toHaveLength(1);

    // 2. Stale >= 24h PQ contact (simulate lock/unlock with 22-day-old contact.createdAt) + empty or timeout -> MUST fail closed!
    const dbBob = mock.db.contacts.find((c) => c.id === bobContact.id)!;
    dbBob.createdAt = Date.now() - 22 * 86_400_000;
    act(() => store.lock());
    await act(async () => {
      await store.unlock(pass);
    });
    const staleBob = store.contacts.find((c) => c.id === bobContact.id)!;
    const ws2 = await connectTo("wss://relay-i1a-2.example", "tok2");
    ws2.sent.length = 0;

    mode = "empty";
    await expect(store.sendMessage(staleBob, "stale-empty-abort")).rejects.toThrow(/无法从中继确认/);
    expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);

    mode = "timeout";
    await expect(store.sendMessage(staleBob, "stale-timeout-abort")).rejects.toThrow(/无法从中继确认/);
    expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 2b. Round-3 I-1a: Server returns valid older gen-1 bundle (stale_server) while local has >=24h old gen-2 -> MUST fail closed AND NOT cache ok:true!
    mode = "stale_b1";
    const callsBeforeStaleServer = lookupCalls;
    await expect(store.sendMessage(staleBob, "stale-server-gen-abort")).rejects.toThrow(/旧代次密钥束/);
    expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    // Repeat immediately -> must re-query key_lookup (proving stale_server was NOT cached as ok:true!)
    await expect(store.sendMessage(staleBob, "stale-server-gen-abort-2")).rejects.toThrow(/旧代次密钥束/);
    expect(lookupCalls).toBe(callsBeforeStaleServer + 2);
    expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // 3. Relay switch during pending key_lookup aborts BOTH DM and Group sends with 0 frames to either relay!
    await act(async () => {
      ws2.emit({
        type: "group_state",
        group_id: "g_i1a_switch",
        name: "SwitchGrp",
        creator: store.identity!.fingerprint.toLowerCase(),
        members: [store.identity!.fingerprint.toLowerCase(), bobFpr],
      });
    });
    await waitFor(() => expect(store.groups.some((g) => g.id === "g_i1a_switch")).toBe(true));
    const grp = store.groups.find((g) => g.id === "g_i1a_switch")!;

    mode = "hold";
    ws2.sent.length = 0;
    const dmSwitchOutcome = store.sendMessage(staleBob, "dm-mid-switch").then(() => null, (e) => e as Error);
    const grpSwitchOutcome = store.sendGroupMessage(grp, "grp-mid-switch").then(() => null, (e) => e as Error);
    await waitFor(() => expect(ws2.sent.some((f) => f.type === "key_lookup" && f.fingerprint === bobFpr)).toBe(true));

    const ws3 = await connectTo("wss://relay-i1a-3.example", "tok3");
    expect((await dmSwitchOutcome)?.message).toMatch(/中继连接已切换或断开/);
    expect((await grpSwitchOutcome)?.message).toMatch(/中继连接已切换或断开/);
    expect(ws2.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(ws3.sent.filter((f) => f.type === "send")).toHaveLength(0);
  }, 35000);

  it("I-4, I-5 & I-9: paces 32-member group key lookups with rate_limited backoff, re-seals failed retries after peer rotation, and aborts auto-rotation when policy changes mid-stage", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i4-i5-i9-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });

    // I-4: Test RelayClient paced key lookup queue (32 peers > 18/sec budget) + rate_limited backoff
    const { RelayClient } = await import("../lib/relay");
    const peers32 = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(40, "a"));
    const lookupTimestamps: number[] = [];
    let rateLimitedTriggered = false;
    let clientWs!: FakeRelaySocket;
    let tok: string | null = null;
    const rc = new RelayClient({
      identity: {
        getPgpPublicKey: () => store.identity!.publicKey,
        getBundle: () => null,
        getFingerprint: () => store.identity!.fingerprint,
        canSign: () => true,
      },
      getToken: () => tok,
      setToken: (t) => {
        tok = t;
      },
      handlers: {
        onStatus: () => {},
        onMessage: () => {},
        onDelivered: () => {},
      },
      socketFactory: (u) => {
        clientWs = new FakeRelaySocket(u);
        const origSend = clientWs.send.bind(clientWs);
        clientWs.send = (data: string) => {
          origSend(data);
          const frame = JSON.parse(data);
          if (frame.type === "key_lookup") {
            lookupTimestamps.push(Date.now());
            // Trigger a real server rate_limited error once on lookup #4
            if (!rateLimitedTriggered && lookupTimestamps.length === 4) {
              rateLimitedTriggered = true;
              clientWs.emit({ type: "error", code: "rate_limited", message: "too many requests" });
              return;
            }
            clientWs.emit({
              type: "key",
              fingerprint: frame.fingerprint,
              public_key: store.identity!.publicKey,
              bundle: null,
            });
          }
        };
        return clientWs;
      },
    });
    rc.connect("wss://relay-i4-pace.example");
    await waitFor(() => expect(clientWs).toBeTruthy());
    clientWs.emit({ type: "hello", server_name: "RelayPace", nonce: "np" });
    await waitFor(() => expect(clientWs.sent.some((f) => f.type === "auth" || f.type === "register")).toBe(true));
    clientWs.emit({ type: "auth_ok", token: "tok_pace", queued: 0 });
    await waitFor(() => expect(rc.status).toBe("online"));

    // Fire 32 concurrent lookups (simulating 32-member group refresh)
    const results = await Promise.all(peers32.map((fpr) => rc.keyLookupOnceDetailed(fpr, 1000)));
    expect(rateLimitedTriggered).toBe(true);
    // At least one received rate_limited explicitly, and the rest succeeded without overwhelming 30/sec server cap
    expect(results.some((r) => r.status === "rate_limited")).toBe(true);
    expect(results.filter((r) => r.status === "found").length).toBeGreaterThanOrEqual(25);
    // Verify no 1-second sliding window emitted > 18 key_lookup frames (strictly matching 18/sec client rate budget)
    for (let i = 0; i < lookupTimestamps.length; i++) {
      const inWindow = lookupTimestamps.filter((t) => t >= lookupTimestamps[i] && t < lookupTimestamps[i] + 1000).length;
      expect(inWindow).toBeLessThanOrEqual(18);
    }

    // I-4: Coalesce duplicate queued key_lookup requests for the same fingerprint even when interleaved behind other queued requests
    const prevWsSend = clientWs.send.bind(clientWs);
    clientWs.send = (data: string) => {
      const frame = JSON.parse(data);
      if (frame.type === "key_lookup") {
        clientWs.sent.push(frame);
        setTimeout(() => {
          clientWs.emit({
            type: "key",
            fingerprint: frame.fingerprint,
            public_key: store.identity!.publicKey,
            bundle: null,
          });
        }, 15);
        return;
      }
      prevWsSend(data);
    };
    const dupPeer = "f".repeat(40);
    const wireCountBeforeDup = clientWs.sent.filter((f) => f.type === "key_lookup" && f.fingerprint === dupPeer).length;
    const fillerPeers = Array.from({ length: 8 }, (_, i) => (i + 100).toString(16).padStart(40, "b"));
    const dupWave = await Promise.all([
      ...fillerPeers.slice(0, 6).map((fpr) => rc.keyLookupOnceDetailed(fpr, 1500)),
      rc.keyLookupOnceDetailed(dupPeer, 1500),
      rc.keyLookupOnceDetailed(fillerPeers[6], 1500),
      rc.keyLookupOnceDetailed(dupPeer, 1500),
      rc.keyLookupOnceDetailed(fillerPeers[7], 1500),
    ]);
    const dupWireCount = clientWs.sent.filter((f) => f.type === "key_lookup" && f.fingerprint === dupPeer).length - wireCountBeforeDup;
    expect(dupWireCount).toBe(1);
    expect(dupWave[6].status).toBe("found");
    expect(dupWave[8].status).toBe("found");
    rc.disconnect();

    // I-5: Failed DM text retry MUST re-seal when peer rotates from gen 1 -> gen 2 (deleting replaced failed message)
    const gen = await openpgp.generateKey({
      type: "ecc",
      curve: "curve25519Legacy",
      userIDs: [{ name: "Bob", email: "b@example.org" }],
      format: "armored",
    });
    const bobPriv = await openpgp.readPrivateKey({ armoredKey: gen.privateKey });
    const bobFpr = bobPriv.getFingerprint().toLowerCase();
    const kr1 = createKeyring();
    const signBinding = async (kr: typeof kr1) => {
      const payload = bundlePgpBindingPayload({
        v: 2,
        pgpFpr: bobFpr,
        edPk: kr.edPk,
        mldsaPk: kr.mldsaPk,
        kemPk: kr.kem.pk,
        xPk: kr.kem.xPk,
        gen: kr.gen ?? 1,
      });
      const m = await openpgp.createMessage({ binary: payload });
      const sigBin = await openpgp.sign({ message: m, signingKeys: bobPriv, detached: true, format: "binary" });
      let bin = "";
      for (const byte of sigBin as Uint8Array) bin += String.fromCharCode(byte);
      return btoa(bin);
    };
    const b1 = buildBundle({ pgpPublic: gen.publicKey, pgpFpr: bobFpr, pgpSig: await signBinding(kr1), keyring: kr1 });
    const kr2 = rotateKeyring(kr1, 14);
    const b2 = buildBundle({ pgpPublic: gen.publicKey, pgpFpr: bobFpr, pgpSig: await signBinding(kr2), keyring: kr2 });

    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(JSON.stringify(b1), "Bob");
    });

    let activeBobBundle = b1;
    let rejectNextSend = true;
    act(() => store.connectRelay("wss://relay-i5.example"));
    const wsI5 = FakeRelaySocket.last!;
    const origSendI5 = wsI5.send.bind(wsI5);
    const sentPayloads: Array<{ msg_id: string; blocks: string[] }> = [];
    wsI5.send = (data: string) => {
      origSendI5(data);
      const frame = JSON.parse(data);
      if (frame.type === "key_lookup") {
        wsI5.emit({ type: "key", fingerprint: frame.fingerprint, public_key: gen.publicKey, bundle: JSON.stringify(activeBobBundle) });
      } else if (frame.type === "send") {
        sentPayloads.push({ msg_id: frame.msg_id, blocks: frame.blocks });
        if (rejectNextSend) {
          rejectNextSend = false;
          setTimeout(() => {
            wsI5.emit({ type: "error", code: "queue_full", op: "send", msg_id: frame.msg_id, message: "full" });
          }, 10);
        } else {
          setTimeout(() => {
            wsI5.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
          }, 10);
        }
      }
    };
    await act(async () => {
      wsI5.emit({ type: "hello", server_name: "RelayI5", nonce: "ni5" });
      await waitFor(() => expect(wsI5.sent.some((f) => f.type === "auth" || f.type === "register")).toBe(true));
      wsI5.emit({ type: "auth_ok", token: "tok_i5", queued: 0 });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));

    await act(async () => {
      await store.sendMessage(bobContact, "retry-after-rotation");
    });
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.body === "retry-after-rotation");
      expect(m?.status).toBe("failed");
    });
    const failedMsg = (store.messages[String(bobContact.id)] ?? []).find((x) => x.body === "retry-after-rotation")!;
    const oldMsgId = failedMsg.msgId;

    // Peer rotates to gen 2 & publishes b2 (old gen 1 pruned on Bob's side)
    activeBobBundle = b2;
    await act(async () => {
      wsI5.emit({ type: "key", fingerprint: bobFpr, public_key: gen.publicKey, bundle: JSON.stringify(b2) });
    });
    await waitFor(() => expect(JSON.parse(store.contacts.find((c) => c.id === bobContact.id)!.publicKey!).gen).toBe(2));

    // Retry failed message -> MUST re-seal with gen 2 (new msgId) AND delete old failed row (no duplicate)
    await act(async () => {
      await store.retryMessage(failedMsg);
    });
    await waitFor(() => {
      const msgs = (store.messages[String(bobContact.id)] ?? []).filter((x) => x.body === "retry-after-rotation");
      expect(msgs).toHaveLength(1);
      expect(msgs[0].msgId).not.toBe(oldMsgId);
      expect(msgs[0].status).toBe("sent");
    });

    // I-9: Changing autoRotatePrekeyDays to 0 while real auto-rotation is mid-stage aborts commit (gen stays unchanged)
    const pqSessionMod = await import("../lib/pqSession");
    const genBeforeI9 = store.prekeyGen ?? 1;
    // Age Alice's kem.createdAt and last-rotated setting by 10 days and re-unlock so auto-rotation becomes eligible
    const rawId = mock.db.identity!;
    const tenDaysAgoI9 = Date.now() - 10 * 86_400_000;
    const krObj = await unprotectKeyringWebCrypto(rawId.pqKeys!, pass);
    krObj.kem.createdAt = tenDaysAgoI9;
    krObj.createdAt = tenDaysAgoI9;
    rawId.pqKeys = await protectKeyringWebCrypto(krObj, pass);
    mock.db.settings.set("pigeon_prekey_last_rotated_at_v1", String(tenDaysAgoI9));
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
      await store.setSetting("autoRotatePrekeyDays", 7);
      await store.setSetting("prekeyGraceDays", 14);
    });

    let releaseStage!: () => void;
    let stageEntered = false;
    const origStage = pqSessionMod.stageRotateKem;
    const stageSpy = vi.spyOn(pqSessionMod, "stageRotateKem").mockImplementation(async (...args) => {
      const staged = await origStage(...args);
      stageEntered = true;
      await new Promise<void>((resolve) => {
        releaseStage = resolve;
      });
      return staged;
    });

    // Connect single-device sync-enabled relay -> triggers real auto-rotate effect!
    act(() => store.connectRelay("wss://relay-i9-auto.example"));
    const wsI9 = FakeRelaySocket.last!;
    const origSendI9 = wsI9.send.bind(wsI9);
    wsI9.send = (data: string) => {
      origSendI9(data);
    };
    await act(async () => {
      wsI9.emit({ type: "hello", server_name: "RelayI9", nonce: "ni9" });
      await waitFor(() => expect(wsI9.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
      wsI9.emit({ type: "auth_ok", token: "tok_i9", queued: 0, device_sync_enabled: true, device_count: 1 });
    });

    await waitFor(() => expect(stageEntered).toBe(true), { timeout: 6000 });
    // User disables auto-rotation (and changes graceDays) mid-stage!
    await act(async () => {
      await store.setSetting("autoRotatePrekeyDays", 0);
      await store.setSetting("prekeyGraceDays", 3);
    });
    releaseStage();
    await new Promise((r) => setTimeout(r, 150));
    stageSpy.mockRestore();
    // Staged rotation MUST have been aborted without incrementing prekeyGen!
    expect(store.prekeyGen ?? 1).toBe(genBeforeI9);

    // M-3: Inside identity lock, manual rotateKeys() at retiringPrekeyCount >= 8 MUST reject without confirmEvictRetiring: true
    // (blocking rapid double-click/queued bypass from 7 -> 8 -> 9!), and succeed once confirmEvictRetiring: true is provided
    while ((store.retiringPrekeyCount ?? 0) < 8) {
      await act(async () => {
        await store.rotateKeys({ silent: true });
      });
    }
    expect(store.retiringPrekeyCount).toBe(8);
    const genAt8 = store.prekeyGen ?? 1;
    await expect(store.rotateKeys({ silent: true })).rejects.toThrow(/8 个历史封装代次/);
    expect(store.prekeyGen ?? 1).toBe(genAt8);
    await act(async () => {
      await store.rotateKeys({ silent: true, confirmEvictRetiring: true });
    });
    await waitFor(() => expect(store.prekeyGen ?? 1).toBe(genAt8 + 1));
  }, 60000);
});
