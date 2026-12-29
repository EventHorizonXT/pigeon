// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMockTauriDb } from "./mockTauriDb";

let activeMock = createMockTauriDb();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => activeMock.invoke(cmd, args),
}));

vi.mock("../lib/platform", async (original) => ({
  ...(await original<typeof import("../lib/platform")>()),
  copyText: vi.fn().mockResolvedValue(undefined),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  saveTextFile: vi.fn().mockResolvedValue(null),
  pickTextFile: vi.fn().mockResolvedValue(null),
}));

import { AppInner } from "../App";
import { PacketSendError, StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import {
  KEYRING_ENC_ALG,
  KEYRING_ENC_ALG_V2,
  b64,
  buildSignedBundle,
  createKeyring,
  normalizeFpr,
  protectKeyring,
  protectKeyringWebCrypto,
  unb64,
  unprotectKeyring,
} from "../lib/bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "../lib/pq";
import {
  ARGON2ID_ALG,
  DEFAULT_ARGON2_M_KIB,
  DEFAULT_ARGON2_P,
  DEFAULT_ARGON2_T,
  createPrimaryPassphraseVerifier,
  createWipeVerifier,
  deriveArgon2idBytes,
  inspectWipeVerifier,
  verifyPrimaryPassphraseDetailed,
  verifyWipePassphraseDetailed,
} from "../lib/wipeProtection";
import { resetWebDbConnection, webDbInvoke } from "../lib/webDb";
import type { WebSocketLike } from "../lib/relay";

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function derivePbkdf2Sha256(passphrase: string, salt: Uint8Array, iters: number): Promise<Uint8Array> {
  const passBytes = new TextEncoder().encode(passphrase);
  const km = await crypto.subtle.importKey("raw", passBytes as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

class FakeRelaySocket implements WebSocketLike {
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  onSend?: (frame: Record<string, unknown>, ws: FakeRelaySocket) => void;

  send(data: string) {
    const parsed = JSON.parse(data) as Record<string, unknown>;
    this.sent.push(parsed);
    this.onSend?.(parsed, this);
  }
  close() {
    this.closed = true;
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

async function makePeerBundle(name: string, email: string) {
  const id = await pgp.generateIdentity({ name, email, passphrase: "" });
  const kr = createKeyring();
  const bundle = await buildSignedBundle(
    { pgpPublic: id.publicKey, pgpFpr: id.fingerprint, keyring: kr },
    (payload) => pgp.signDetachedWithPrivateKeyB64(payload, id.privateKey, ""),
  );
  return {
    id,
    fpr: normalizeFpr(id.fingerprint),
    bundle,
    bundleJson: JSON.stringify(bundle),
  };
}

async function mountStoreProbe() {
  let latest!: ReturnType<typeof useStore>;
  function Probe() {
    latest = useStore();
    return null;
  }
  const rendered = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest?.ready).toBe(true));
  return { ...rendered, getStore: () => latest };
}

beforeEach(async () => {
  activeMock = createMockTauriDb();
  pgp.lockIdentity();
  localStorage.clear();
  await resetWebDbConnection();
  vi.clearAllMocks();
});

afterEach(async () => {
  vi.useRealTimers();
  cleanup();
  pgp.lockIdentity();
  localStorage.clear();
  await resetWebDbConnection();
  vi.unstubAllGlobals();
});

describe("Pillar 1: Argon2id KDF golden vectors & v1 PBKDF2 backward compatibility", () => {
  it("matches pure-Rust pigeon-core Argon2id golden vectors byte-for-byte and validates bounds", async () => {
    // Golden Vector 1 (from pigeon-core/src/kdf.rs): password + somesalt, m=8192 KiB, t=1, p=1
    const salt1 = new TextEncoder().encode("somesalt");
    const dk1 = deriveArgon2idBytes("password", salt1, 8192, 1, 1);
    expect(bytesToHex(dk1)).toBe("07200454a4c2369a893741c6bf6355f29bf357857cc5eb8e8795104fbe70a38e");

    // Golden Vector 2 (standard production params: m=32768 KiB, t=3, p=1)
    const salt2 = new Uint8Array(16).fill(7);
    const dk2 = deriveArgon2idBytes("StrongPass!2026", salt2, DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_T, DEFAULT_ARGON2_P);
    expect(bytesToHex(dk2)).toBe("a877e379ec210cca7534796d55a40b4881469a38f7c4c2d7c12f717e31d29f7a");

    // Cross-verify Rust-formatted domain-separated v2 verifier records in TypeScript
    const wipeDomainHash = deriveArgon2idBytes(
      "StrongPass!2026",
      salt2,
      DEFAULT_ARGON2_M_KIB,
      DEFAULT_ARGON2_T,
      DEFAULT_ARGON2_P,
    );
    const rustFormattedWipeRecord = JSON.stringify({
      v: 2,
      alg: ARGON2ID_ALG,
      mKiB: DEFAULT_ARGON2_M_KIB,
      t: DEFAULT_ARGON2_T,
      p: DEFAULT_ARGON2_P,
      saltB64: b64(salt2),
      hashB64: b64(wipeDomainHash),
    });
    const primaryDomainHash = deriveArgon2idBytes(
      "pigeon-primary-pass-v1:StrongPass!2026",
      salt2,
      DEFAULT_ARGON2_M_KIB,
      DEFAULT_ARGON2_T,
      DEFAULT_ARGON2_P,
    );
    const rustFormattedPrimaryRecord = JSON.stringify({
      v: 2,
      alg: ARGON2ID_ALG,
      mKiB: DEFAULT_ARGON2_M_KIB,
      t: DEFAULT_ARGON2_T,
      p: DEFAULT_ARGON2_P,
      saltB64: b64(salt2),
      hashB64: b64(primaryDomainHash),
    });
    expect(inspectWipeVerifier(rustFormattedWipeRecord).state).toBe("valid");
    expect(inspectWipeVerifier(rustFormattedPrimaryRecord).state).toBe("valid");
    expect(await verifyWipePassphraseDetailed("StrongPass!2026", rustFormattedWipeRecord)).toEqual({ status: "match" });
    expect(await verifyPrimaryPassphraseDetailed("StrongPass!2026", rustFormattedWipeRecord)).toEqual({ status: "mismatch" });
    expect(await verifyPrimaryPassphraseDetailed("StrongPass!2026", rustFormattedPrimaryRecord)).toEqual({ status: "match" });
    expect(await verifyWipePassphraseDetailed("StrongPass!2026", rustFormattedPrimaryRecord)).toEqual({ status: "mismatch" });
    expect(await verifyPrimaryPassphraseDetailed("WrongPass!2026", rustFormattedPrimaryRecord)).toEqual({ status: "mismatch" });

    // Newly created primary & backup verifiers default to v2 Argon2id (32 MiB, t=3, p=1)
    const newPrimary = JSON.parse(await createPrimaryPassphraseVerifier("Primary#2026")) as Record<string, unknown>;
    expect(newPrimary.v).toBe(2);
    expect(newPrimary.alg).toBe("ARGON2ID");
    expect(newPrimary.mKiB).toBe(32_768);
    expect(newPrimary.t).toBe(3);
    expect(newPrimary.p).toBe(1);

    const newBackup = JSON.parse(await createWipeVerifier("Backup#2026")) as Record<string, unknown>;
    expect(newBackup.v).toBe(2);
    expect(newBackup.alg).toBe("ARGON2ID");
    expect(newBackup.mKiB).toBe(32_768);

    // Out-of-bounds Argon2id parameters must be classified as corrupted
    for (const badPatch of [
      { mKiB: 4096 },
      { mKiB: 524_288 },
      { t: 0 },
      { t: 17 },
      { p: 0 },
      { p: 5 },
      { saltB64: b64(new Uint8Array(4)) },
      { hashB64: b64(new Uint8Array(16)) },
    ]) {
      const badJson = JSON.stringify({ ...JSON.parse(rustFormattedPrimaryRecord), ...badPatch });
      expect(inspectWipeVerifier(badJson).state).toBe("corrupted");
    }
  });

  it("maintains 100% backward compatibility with v1 PBKDF2 verifiers, keyrings, and legacy .pigeon.json backups", async () => {
    // 1. v1 PBKDF2 verifiers verify seamlessly
    const legacyV1Wipe = await createWipeVerifier("LegacyBackup#1", 12_000);
    const legacyV1Primary = await createPrimaryPassphraseVerifier("LegacyMain#1", 12_000);
    expect(JSON.parse(legacyV1Wipe).v).toBe(1);
    expect(JSON.parse(legacyV1Primary).v).toBe(1);
    expect(await verifyWipePassphraseDetailed("LegacyBackup#1", legacyV1Wipe)).toEqual({ status: "match" });
    expect(await verifyPrimaryPassphraseDetailed("LegacyMain#1", legacyV1Primary)).toEqual({ status: "match" });

    // 2. v1 PBKDF2 ProtectedKeyring unprotects seamlessly; new protectKeyring uses v2 Argon2id
    const kr = createKeyring();
    const v1Enc = await protectKeyringWebCrypto(kr, "LegacyKeyPass#1", 12_000);
    expect(JSON.parse(v1Enc).enc).toBe(KEYRING_ENC_ALG);
    const v1Dec = await unprotectKeyring(v1Enc, "LegacyKeyPass#1");
    expect(v1Dec.edPk).toBe(kr.edPk);

    const v2Enc = await protectKeyring(kr, "Argon2KeyPass#2");
    const v2Parsed = JSON.parse(v2Enc) as Record<string, unknown>;
    expect(v2Parsed.v).toBe(2);
    expect(v2Parsed.kdf).toBe("ARGON2ID");
    expect(v2Parsed.enc).toBe(KEYRING_ENC_ALG_V2);
    expect(v2Parsed.mKiB).toBe(32_768);
    expect(v2Parsed.t).toBe(3);
    expect(v2Parsed.p).toBe(1);
    const v2Dec = await unprotectKeyring(v2Enc, "Argon2KeyPass#2");
    expect(v2Dec.edPk).toBe(kr.edPk);

    // 3. Full backup export uses Argon2id and restores cleanly; legacy PBKDF2-SHA256 .pigeon.json also imports cleanly
    const { getStore } = await mountStoreProbe();
    await act(async () => {
      await getStore().createIdentity({
        name: "BackupOwner",
        email: "owner@example.org",
        passphrase: "OwnerPass#2026",
        curve: "curve25519",
      });
    });
    const origFpr = getStore().identity!.fingerprint;
    const exportedJson = await getStore().exportFullBackup("ExportPass#2026");
    const exportedEnv = JSON.parse(exportedJson) as Record<string, unknown>;
    expect(exportedEnv.v).toBe(2);
    expect(exportedEnv.kdf).toBe("ARGON2ID");
    expect(exportedEnv.enc).toBe("ARGON2ID/XChaCha20-Poly1305");
    expect(exportedEnv.mKiB).toBe(32_768);
    expect(exportedEnv.t).toBe(3);
    expect(exportedEnv.p).toBe(1);

    // Re-wrap the inner decrypted payload into a legacy v1 PBKDF2-SHA256 .pigeon.json envelope
    const innerSalt = unb64(String(exportedEnv.salt));
    const innerNonce = unb64(String(exportedEnv.nonce));
    const innerCt = unb64(String(exportedEnv.ct));
    const argonKey = deriveArgon2idBytes("ExportPass#2026", innerSalt, 32_768, 3, 1);
    const plainPayloadBytes = aeadDecrypt(argonKey, innerNonce, innerCt);
    argonKey.fill(0);

    const legacySalt = randomSeed(16);
    const legacyNonce = randomSeed(24);
    const legacyKey = await derivePbkdf2Sha256("ExportPass#2026", legacySalt, 12_000);
    const legacyCt = aeadEncrypt(legacyKey, legacyNonce, plainPayloadBytes);
    legacyKey.fill(0);
    const legacyBackupJson = JSON.stringify({
      v: 2,
      kind: "pigeon-full-backup",
      enc: "PBKDF2-SHA256/XChaCha20-Poly1305",
      iters: 12_000,
      salt: b64(legacySalt),
      nonce: b64(legacyNonce),
      ct: b64(legacyCt),
    });

    // Clear workspace and import legacy PBKDF2 backup -> succeeds and restores exact fingerprint
    await act(async () => {
      await getStore().wipeData();
    });
    expect(getStore().hasIdentity).toBe(false);

    await act(async () => {
      await getStore().importFullBackup(legacyBackupJson, "ExportPass#2026");
    });
    expect(getStore().unlocked).toBe(true);
    expect(getStore().identity?.fingerprint).toBe(origFpr);

    // Clear workspace again and import v2 Argon2id backup -> succeeds and restores exact fingerprint
    await act(async () => {
      await getStore().wipeData();
    });
    await act(async () => {
      await getStore().importFullBackup(exportedJson, "ExportPass#2026");
    });
    expect(getStore().unlocked).toBe(true);
    expect(getStore().identity?.fingerprint).toBe(origFpr);
  });
});

describe("Pillar 3: Multi-identity isolation, strict single-active switching & Apple HIG UI", () => {
  it("runs full multi-identity lifecycle across App, UnlockModal, Onboarding, Sidebar, and SettingsView with zero cross-profile leakage", async () => {
    const peerA = await makePeerBundle("张敏", "zhang@example.org");
    const peerB = await makePeerBundle("陈涛", "chen@example.org");

    let storeRef!: ReturnType<typeof useStore>;
    function StoreTap() {
      storeRef = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <StoreTap />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef?.ready).toBe(true));

    // 1. Profile A ("default"): create identity & add contact + profile-scoped localStorage preference
    await act(async () => {
      await storeRef.createIdentity({
        name: "林岚",
        email: "lin@example.org",
        passphrase: "ProfileA#2026",
        curve: "curve25519",
      });
    });
    await act(async () => {
      await storeRef.addContactFromKey(peerA.bundleJson, "张敏");
    });
    const fprA = storeRef.identity!.fingerprint;
    expect(storeRef.contacts.map((c) => c.name)).toEqual(["张敏"]);

    // 2. Open Sidebar profile switcher popover and click "+ 添加新身份" -> creates Profile B & switches atomically
    await waitFor(() => expect(screen.getByTestId("sidebar-profile-switcher-btn")).toBeTruthy());
    fireEvent.click(screen.getByTestId("sidebar-profile-switcher-btn"));
    expect(screen.getByTestId("sidebar-profile-menu")).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByTestId("sidebar-add-profile-btn"));
    });

    // Verify Profile A is strictly locked, sessions cleared, ZERO Profile A contacts visible, lands on Onboarding with back-to-existing escape hatch
    await waitFor(() => expect(storeRef.activeProfileId).not.toBe("default"));
    const profileBId = storeRef.activeProfileId;
    expect(storeRef.unlocked).toBe(false);
    expect(storeRef.hasIdentity).toBe(false);
    expect(storeRef.contacts).toHaveLength(0);
    expect(pgp.isUnlocked()).toBe(false);
    expect(pqSession.isPqUnlocked()).toBe(false);

    // Onboarding renders escape hatch "返回切换已有身份"
    const backToExistingBtn = await waitFor(() => screen.getByTestId("onboarding-switch-profile-btn"));
    expect(backToExistingBtn.textContent).toContain("返回切换已有身份");

    // 3. Click escape hatch -> returns to Profile A on UnlockModal
    await act(async () => {
      fireEvent.click(backToExistingBtn);
    });
    await waitFor(() => expect(storeRef.activeProfileId).toBe("default"));
    await waitFor(() => expect(screen.getByTestId("unlock-active-profile")).toBeTruthy());

    // H1 / A1 锁屏零泄露：多身份解锁前仅显示匿名槽位编号（「身份 1」），绝不暴露真实昵称、头像或指纹片段；列表默认折叠
    const activePill = screen.getByTestId("unlock-active-profile");
    const activePillText = activePill.textContent ?? "";
    expect(activePillText).toContain("身份 1");
    expect(activePillText).not.toContain("林岚");
    const prefix16 = fprA.replace(/\s+/g, "").slice(0, 16).toUpperCase();
    const forbiddenTail = `${prefix16.slice(-8, -4)} ${prefix16.slice(-4)}`;
    expect(activePillText).not.toContain(forbiddenTail);
    expect(activePillText).not.toContain(prefix16.slice(0, 8));
    expect(activePill.querySelector(".avatar")).toBeNull();
    expect(screen.queryByTestId("unlock-profile-list")).toBeNull();

    // Click "切换身份" -> expands profile list showing anonymous slots ONLY ("身份 1", "身份 2") and "+ 添加新身份"
    fireEvent.click(screen.getByTestId("unlock-switch-profile-btn"));
    const profileListEl = screen.getByTestId("unlock-profile-list");
    expect(profileListEl).toBeTruthy();
    expect(profileListEl.textContent).not.toContain("林岚");
    expect(profileListEl.textContent).not.toContain(forbiddenTail);
    expect(screen.getByTestId("unlock-profile-option-default").textContent).toContain("身份 1");
    expect(screen.getByTestId(`unlock-profile-option-${profileBId}`).textContent).toContain("身份 2");
    expect(screen.getByTestId("unlock-add-profile-btn")).toBeTruthy();

    // 4. Switch to Profile B from UnlockModal -> create Profile B identity & contact
    await act(async () => {
      fireEvent.click(screen.getByTestId(`unlock-profile-option-${profileBId}`));
    });
    await waitFor(() => expect(storeRef.activeProfileId).toBe(profileBId));

    await act(async () => {
      await storeRef.createIdentity({
        name: "周明",
        email: "zhou@example.org",
        passphrase: "ProfileB#2026",
        curve: "curve25519",
      });
    });
    await act(async () => {
      await storeRef.addContactFromKey(peerB.bundleJson, "陈涛");
    });
    expect(storeRef.contacts.map((c) => c.name)).toEqual(["陈涛"]);
    expect(storeRef.identity!.fingerprint).not.toBe(fprA);

    // 5. Switch back to Profile A via Sidebar popover -> Profile B locked immediately, UnlockModal shows Profile A only by default
    fireEvent.click(screen.getByTestId("sidebar-profile-switcher-btn"));
    await act(async () => {
      fireEvent.click(screen.getByTestId("sidebar-profile-option-default"));
    });
    await waitFor(() => expect(storeRef.activeProfileId).toBe("default"));
    expect(storeRef.unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(pqSession.isPqUnlocked()).toBe(false);
    expect(screen.queryByTestId("unlock-profile-list")).toBeNull();

    // Unlock Profile A -> restores Profile A identity & contacts 100% intact with zero Profile B leakage
    await act(async () => {
      await storeRef.unlock("ProfileA#2026");
    });
    expect(storeRef.unlocked).toBe(true);
    expect(storeRef.identity?.fingerprint).toBe(fprA);
    expect(storeRef.contacts.map((c) => c.name)).toEqual(["张敏"]);

    // 6. Open Settings -> inspect multi-identity & security posture, verify "default" delete button is protected,
    //    verify Sidebar "管理身份" switches an already-mounted SettingsView back to "identity" tab, rename & remove Profile B
    act(() => {
      storeRef.setView({ type: "settings" });
    });
    await waitFor(() => expect(screen.getByTestId("settings-multi-identity-security")).toBeTruthy());
    expect(screen.getByTestId("settings-security-posture")).toBeTruthy();
    expect(screen.getByTestId("settings-security-posture").textContent).toContain("Argon2id");
    // P2-02: "default" profile cannot be deleted via UI or IPC
    expect(screen.queryByTestId("settings-delete-profile-default")).toBeNull();
    await expect(storeRef.deleteProfile("default")).rejects.toThrow(/受保护/);

    // P2-06: switch SettingsView to "security" tab, then click Sidebar "管理身份" -> returns cleanly to "identity" tab
    const securityTab = screen.getByRole("tab", { name: /锁定与数据保护/ });
    const identityTab = screen.getByRole("tab", { name: /身份与备份/ });
    fireEvent.click(securityTab);
    expect(securityTab.getAttribute("aria-selected")).toBe("true");
    expect(identityTab.getAttribute("aria-selected")).toBe("false");
    fireEvent.click(screen.getByTestId("sidebar-profile-switcher-btn"));
    fireEvent.click(screen.getByTestId("sidebar-manage-profiles-btn"));
    await waitFor(() => expect(identityTab.getAttribute("aria-selected")).toBe("true"));
    expect(securityTab.getAttribute("aria-selected")).toBe("false");

    // Rename Profile B
    fireEvent.click(screen.getByTestId(`settings-rename-profile-${profileBId}`));
    const renameInput = screen.getByLabelText("新身份标签") as HTMLInputElement;
    fireEvent.change(renameInput, { target: { value: "工作身份" } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "保存" }));
    });
    await waitFor(() => expect(screen.getByTestId(`settings-profile-row-${profileBId}`).textContent).toContain("工作身份"));

    // Seed Profile B scoped localStorage keys and verify deleteProfile removes them cleanly
    localStorage.setItem(`pigeon:${profileBId}:pigeon-workspace-sync-event`, '{"kind":"lock"}');
    localStorage.setItem(`pigeon:${profileBId}:pigeon-relay-token:wss://b.test:bbb`, "tok-b");

    // Delete Profile B -> requires confirmation modal; Profile A stays 100% intact
    fireEvent.click(screen.getByTestId(`settings-delete-profile-${profileBId}`));
    const confirmDialog = await waitFor(() => screen.getByRole("dialog"));
    await act(async () => {
      fireEvent.click(within(confirmDialog).getByRole("button", { name: "确认移除" }));
    });
    await waitFor(() => expect(storeRef.profiles.some((p) => p.id === profileBId)).toBe(false));
    expect(localStorage.getItem(`pigeon:${profileBId}:pigeon-workspace-sync-event`)).toBeNull();
    expect(localStorage.getItem(`pigeon:${profileBId}:pigeon-relay-token:wss://b.test:bbb`)).toBeNull();
    expect(storeRef.activeProfileId).toBe("default");
    expect(storeRef.unlocked).toBe(true);
    expect(storeRef.identity?.fingerprint).toBe(fprA);
    expect(storeRef.contacts.map((c) => c.name)).toEqual(["张敏"]);
  });

  it("P1-01 & P2-02: webDbInvoke pins per-tab boundProfileId (zero cross-tab IDB bleed), fails closed on blocked delete, and protects default", async () => {
    // Lightweight in-memory IndexedDB supporting multiple named DBs + controllable onblocked on deleteDatabase
    const dbs = new Map<
      string,
      Map<string, { keyPath?: string; autoIncrement?: boolean; seq: number; data: Map<unknown, unknown> }>
    >();
    let blockNextDeleteFor: string | null = null;

    function makeReq<T>(fn: () => T): IDBRequest<T> {
      const req = {
        result: undefined as unknown as T,
        error: null as DOMException | null,
        onsuccess: null as ((ev: Event) => void) | null,
        onerror: null as ((ev: Event) => void) | null,
      };
      queueMicrotask(() => {
        try {
          req.result = fn();
          req.onsuccess?.({} as Event);
        } catch (e) {
          req.error = e as DOMException;
          req.onerror?.({} as Event);
        }
      });
      return req as unknown as IDBRequest<T>;
    }

    const fakeIdb = {
      open(name: string) {
        const req = {
          result: null as unknown as IDBDatabase,
          error: null as DOMException | null,
          onupgradeneeded: null as ((ev: Event) => void) | null,
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
        };
        queueMicrotask(() => {
          const isNew = !dbs.has(name);
          if (isNew) dbs.set(name, new Map());
          const stores = dbs.get(name)!;
          const db = {
            objectStoreNames: { contains: (s: string) => stores.has(s) },
            createObjectStore(s: string, opts?: { keyPath?: string; autoIncrement?: boolean }) {
              stores.set(s, { keyPath: opts?.keyPath, autoIncrement: opts?.autoIncrement, seq: 0, data: new Map() });
              return { createIndex: () => {} };
            },
            close: () => {},
            transaction(_names: string[]) {
              const tx = {
                oncomplete: null as (() => void) | null,
                onerror: null as (() => void) | null,
                onabort: null as (() => void) | null,
                error: null as DOMException | null,
                abort: () => {
                  queueMicrotask(() => tx.onabort?.());
                },
                objectStore(s: string) {
                  const st = stores.get(s)!;
                  return {
                    get: (k: unknown) => makeReq(() => st.data.get(k)),
                    getAll: () => makeReq(() => [...st.data.values()]),
                    getAllKeys: () => makeReq(() => [...st.data.keys()]),
                    count: () => makeReq(() => st.data.size),
                    put: (v: Record<string, unknown>, k?: unknown) =>
                      makeReq(() => {
                        const key = st.keyPath ? v[st.keyPath] : k;
                        if (st.autoIncrement && (!key || key === 0)) {
                          const next = ++st.seq;
                          const copy = { ...v, [st.keyPath!]: next };
                          st.data.set(next, copy);
                          return next;
                        }
                        st.data.set(key, v);
                        return key;
                      }),
                    add: (v: Record<string, unknown>, k?: unknown) =>
                      makeReq(() => {
                        const key = st.keyPath ? v[st.keyPath] : k;
                        if (st.autoIncrement && (!key || key === 0)) {
                          const next = ++st.seq;
                          const copy = { ...v, [st.keyPath!]: next };
                          st.data.set(next, copy);
                          return next;
                        }
                        st.data.set(key, v);
                        return key;
                      }),
                    delete: (k: unknown) => makeReq(() => { st.data.delete(k); return undefined; }),
                    clear: () => makeReq(() => { st.data.clear(); return undefined; }),
                  };
                },
              };
              queueMicrotask(() => queueMicrotask(() => tx.oncomplete?.()));
              return tx as unknown as IDBTransaction;
            },
          };
          req.result = db as unknown as IDBDatabase;
          if (isNew) req.onupgradeneeded?.({} as Event);
          req.onsuccess?.({} as Event);
        });
        return req as unknown as IDBOpenDBRequest;
      },
      deleteDatabase(name: string) {
        const req = {
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onblocked: null as ((ev: Event) => void) | null,
          error: null as DOMException | null,
        };
        queueMicrotask(() => {
          if (blockNextDeleteFor === name) {
            req.onblocked?.({} as Event);
            return;
          }
          dbs.delete(name);
          req.onsuccess?.({} as Event);
        });
        return req as unknown as IDBOpenDBRequest;
      },
    };
    vi.stubGlobal("indexedDB", fakeIdb);

    const posture = (await webDbInvoke("security_posture")) as Record<string, unknown>;
    expect(posture.ramEncryptedCustody).toBe(false);
    expect(posture.kdfDefault).toBe("ARGON2ID");
    expect(posture.keystoreBackend).toBe("web_browser_none");

    const initial = (await webDbInvoke("profile_list")) as { activeProfileId: string; profiles: Array<{ id: string }> };
    expect(initial.activeProfileId).toBe("default");
    expect(initial.profiles.map((p) => p.id)).toEqual(["default"]);

    await expect(webDbInvoke("profile_switch", { profileId: "../escape", rendererId: "r1" })).rejects.toThrow();
    await expect(webDbInvoke("profile_delete", { profileId: "a/b", rendererId: "r1" })).rejects.toThrow();

    // Create Profile B while THIS tab remains bound to "default" (Profile A)
    const profB = (await webDbInvoke("profile_create", { label: "ProfileB" })) as { id: string };
    await webDbInvoke("contact_add", {
      contact: { id: 0, name: "OnlyInA", publicKey: null, fingerprint: "11".repeat(20), verified: false, createdAt: 10 },
    });

    // P1-01 Probe 1: Simulate Tab 1 switching localStorage["pigeon_profiles_v1"].activeProfileId to Profile B!
    const sharedReg = JSON.parse(localStorage.getItem("pigeon_profiles_v1")!) as {
      v: number;
      activeProfileId: string;
      profiles: Array<{ id: string }>;
    };
    sharedReg.activeProfileId = profB.id;
    localStorage.setItem("pigeon_profiles_v1", JSON.stringify(sharedReg));

    // Tab 2 (still pinned to "default") writes a contact -> MUST land strictly in "default", NEVER in Profile B!
    await webDbInvoke("contact_add", {
      contact: { id: 0, name: "StaysInAFromTab2", publicKey: null, fingerprint: "22".repeat(20), verified: false, createdAt: 20 },
    });
    const contactsInA = (await webDbInvoke("contacts_list")) as Array<{ name: string }>;
    expect(contactsInA.map((c) => c.name).sort()).toEqual(["OnlyInA", "StaysInAFromTab2"]);

    // Explicitly switch to Profile B and verify Profile B has ZERO leaked records from Tab 2!
    await webDbInvoke("profile_switch", { profileId: profB.id, rendererId: "r1" });
    const contactsInB = (await webDbInvoke("contacts_list")) as Array<{ name: string }>;
    expect(contactsInB).toHaveLength(0);

    // P2-02: "default" CANNOT be deleted in WebDB even when Profile B exists
    await expect(webDbInvoke("profile_delete", { profileId: "default", rendererId: "r1" })).rejects.toThrow(/受保护/);

    // P1-01: When another tab deletes our currently bound Profile B from shared registry, access fails closed!
    const regWithoutB = JSON.parse(localStorage.getItem("pigeon_profiles_v1")!) as {
      v: number;
      activeProfileId: string;
      profiles: Array<{ id: string }>;
    };
    regWithoutB.profiles = regWithoutB.profiles.filter((p) => p.id !== profB.id);
    regWithoutB.activeProfileId = "default";
    localStorage.setItem("pigeon_profiles_v1", JSON.stringify(regWithoutB));
    await expect(webDbInvoke("contacts_list")).rejects.toThrow(/已被移除|已中止/);

    // Restore registry with B, switch back to default, and verify deleteDatabase onblocked REJECTS without dropping registry entry!
    sharedReg.activeProfileId = "default";
    localStorage.setItem("pigeon_profiles_v1", JSON.stringify(sharedReg));
    await webDbInvoke("profile_switch", { profileId: "default", rendererId: "r1" });
    blockNextDeleteFor = `pigeon-secure-db-v1:${profB.id}`;
    await expect(webDbInvoke("profile_delete", { profileId: profB.id, rendererId: "r1" })).rejects.toThrow(/其他标签页/);
    const afterBlocked = (await webDbInvoke("profile_list")) as { profiles: Array<{ id: string }> };
    expect(afterBlocked.profiles.some((p) => p.id === profB.id)).toBe(true);

    // Unblock and delete Profile B cleanly
    blockNextDeleteFor = null;
    const afterDelete = (await webDbInvoke("profile_delete", { profileId: profB.id, rendererId: "r1" })) as {
      profiles: Array<{ id: string }>;
    };
    expect(afterDelete.profiles.some((p) => p.id === profB.id)).toBe(false);
  });

  it("P1-02 & P2-05: non-default Profile B never steals legacy unprefixed localStorage tokens, and v1+Argon2id backup is rejected", async () => {
    // Seed legacy unprefixed tokens belonging to "default"
    const legacyRelayKey = "pigeon-relay-token:wss://legacy-relay.example.org:aaaa";
    const legacyRoomKey = "pigeon-room-token:https://legacy-room.example.org:aaaa";
    localStorage.setItem(legacyRelayKey, "default-legacy-relay-secret");
    localStorage.setItem(legacyRoomKey, "default-legacy-room-secret");

    const { getStore } = await mountStoreProbe();
    // Create and switch to non-default Profile B BEFORE unlocking "default"
    await act(async () => {
      await getStore().createProfile("非默认档案B");
    });
    expect(getStore().activeProfileId).not.toBe("default");

    // Create identity in Profile B, lock, and unlock Profile B -> triggers hydrateSessionTokens()
    await act(async () => {
      await getStore().createIdentity({
        name: "ProfileBOwner",
        email: "b@example.org",
        passphrase: "ProfileBPass#1",
        curve: "curve25519",
      });
    });
    act(() => getStore().lock());
    await act(async () => {
      await getStore().unlock("ProfileBPass#1");
    });

    // Legacy unprefixed keys MUST remain untouched in localStorage and NOT stolen into Profile B's DB!
    expect(localStorage.getItem(legacyRelayKey)).toBe("default-legacy-relay-secret");
    expect(localStorage.getItem(legacyRoomKey)).toBe("default-legacy-room-secret");
    expect(activeMock.db.settings.get("session_tokens_v1")).toBeUndefined();

    // P2-05: importFullBackup rejects v: 1 paired with ARGON2ID/XChaCha20-Poly1305
    const invalidV1Argon2 = JSON.stringify({
      v: 1,
      kind: "pigeon-full-backup",
      kdf: "ARGON2ID",
      enc: "ARGON2ID/XChaCha20-Poly1305",
      mKiB: 32_768,
      t: 3,
      p: 1,
      salt: b64(randomSeed(16)),
      nonce: b64(randomSeed(24)),
      ct: b64(new Uint8Array(32)),
    });
    await expect(getStore().importFullBackup(invalidV1Argon2, "AnyPass#1")).rejects.toThrow(/不是有效的密鸽完整加密身份备份/);
  });

  it("R2-P2-01: rejects stale partialDelete, messageDelete, and messageSetStatus calls carrying old writeToken", async () => {
    const { tauri } = await import("../lib/db");
    const { beginActiveWriteSession, endActiveWriteSession } = await import("../lib/sessionFence");

    const sessionA = beginActiveWriteSession();
    // Seed colliding row IDs in the active workspace
    const msg = await tauri.messageAdd({
      contactId: null,
      groupId: null,
      direction: "in",
      body: "keep-me",
      msgId: "m-fence-1",
      blocks: [],
      signatureOk: false,
      status: "local",
      senderFpr: null,
      channel: "offline",
      createdAt: 100,
    });
    await tauri.partialUpsert({
      msgId: "p-fence-1",
      total: 2,
      received: JSON.stringify({ "0": "block0" }),
      contextContactId: null,
      createdAt: 100,
    });

    // Rotate session (simulating lock / profile switch) so sessionA becomes stale
    endActiveWriteSession(sessionA);
    const sessionB = beginActiveWriteSession();
    expect(sessionB).not.toBe(sessionA);

    await expect(tauri.partialDelete("p-fence-1", undefined, sessionA)).rejects.toThrow();
    await expect(tauri.messageDelete(msg.id, undefined, sessionA)).rejects.toThrow();
    await expect(tauri.messageSetStatus(msg.id, "failed", undefined, sessionA)).rejects.toThrow();

    // Verify all colliding rows remain untouched under sessionB
    expect(await tauri.partialList()).toHaveLength(1);
    const rows = await tauri.messagesList(null);
    expect(rows.find((r) => r.id === msg.id)?.status).toBe("local");

    // Verify mock backend lockGen fencing directly as well
    const init1 = (await activeMock.invoke("core_pgp_init_session", {})) as { rendererId: string; floor: number };
    const init2 = (await activeMock.invoke("core_pgp_init_session", {})) as {
      rendererId: string;
      floor: number;
    };
    expect(init2.floor).toBeGreaterThan(init1.floor);
    await expect(
      activeMock.invoke("partial_delete", { msgId: "p-fence-1", rendererId: init1.rendererId, lockGen: init1.floor }),
    ).rejects.toThrow();
    await expect(
      activeMock.invoke("message_delete", { id: msg.id, rendererId: init1.rendererId, lockGen: init1.floor }),
    ).rejects.toThrow();
    await expect(
      activeMock.invoke("message_set_status", {
        id: msg.id,
        status: "failed",
        rendererId: init1.rendererId,
        lockGen: init1.floor,
      }),
    ).rejects.toThrow();
    expect(await tauri.partialList()).toHaveLength(1);
    expect((await tauri.messagesList(null)).find((r) => r.id === msg.id)?.status).toBe("local");
    endActiveWriteSession(sessionB);
  });

  it("R2-P2-02: enforces both unbound and bound PENDING_WIPE_RETRY_KEY markers on profile switch and active delete fallback", async () => {
    const { getStore } = await mountStoreProbe();
    await act(async () => {
      await getStore().createIdentity({
        name: "DefaultOwner",
        email: "def@example.org",
        passphrase: "DefPass#2026",
        curve: "curve25519",
      });
    });
    const defaultGate = (await activeMock.invoke("identity_gate_status", {})) as { workspaceEpoch: string };
    const defaultEpoch = defaultGate.workspaceEpoch;
    const defaultFpr = getStore().identity!.fingerprint.toLowerCase();

    // Create and switch to Profile B (leaves "default" clean)
    await act(async () => {
      await getStore().createProfile("ProfileB");
    });
    const profileBId = getStore().activeProfileId;
    expect(profileBId).not.toBe("default");

    // 1) Bound active marker on "default" (matching workspaceEpoch) -> switchProfile enters initState="error" (not unbound)
    const boundMsg = "上次清除中断（已绑定当前代次），请重试";
    localStorage.setItem(
      "pigeon_pending_wipe_retry",
      JSON.stringify({ message: boundMsg, targetEpoch: defaultEpoch, targetFingerprint: defaultFpr }),
    );
    await act(async () => {
      await getStore().switchProfile("default");
    });
    expect(getStore().activeProfileId).toBe("default");
    expect(getStore().initState).toBe("error");
    expect(getStore().pendingWipeUnbound).toBe(false);
    expect(getStore().initError).toBe(boundMsg);

    // 2) Unbound legacy marker on "default" -> switchProfile enters initState="error" with pendingWipeUnbound=true
    await act(async () => {
      await getStore().switchProfile(profileBId);
    });
    expect(getStore().initState).toBe("ready");
    localStorage.setItem("pigeon_pending_wipe_retry", "legacy plain wipe marker");
    await act(async () => {
      await getStore().switchProfile("default");
    });
    expect(getStore().initState).toBe("error");
    expect(getStore().pendingWipeUnbound).toBe(true);
    expect(getStore().initError).toContain("未绑定目标代次或指纹");

    // 3) Active deleteProfile fallback to "default" with bound active marker -> enters initState="error"
    await act(async () => {
      await getStore().switchProfile(profileBId);
    });
    localStorage.setItem(
      "pigeon_pending_wipe_retry",
      JSON.stringify({ message: boundMsg, targetEpoch: defaultEpoch }),
    );
    await act(async () => {
      await getStore().deleteProfile(profileBId);
    });
    expect(getStore().activeProfileId).toBe("default");
    expect(getStore().initState).toBe("error");
    expect(getStore().pendingWipeUnbound).toBe(false);
    expect(getStore().initError).toBe(boundMsg);

    // 4) Active deleteProfile fallback to "default" with unbound legacy marker -> enters initState="error" with pendingWipeUnbound=true
    let profileCId = "";
    await act(async () => {
      const c = await getStore().createProfile("ProfileC");
      profileCId = c.id;
    });
    localStorage.setItem("pigeon_pending_wipe_retry", "legacy plain wipe marker 2");
    await act(async () => {
      await getStore().deleteProfile(profileCId);
    });
    expect(getStore().activeProfileId).toBe("default");
    expect(getStore().initState).toBe("error");
    expect(getStore().pendingWipeUnbound).toBe(true);

    // 5) Active deleteProfile fallback to "default" with stale targetEpoch -> prunes marker and enters initState="ready"
    let profileDId = "";
    await act(async () => {
      const d = await getStore().createProfile("ProfileD");
      profileDId = d.id;
    });
    localStorage.setItem(
      "pigeon_pending_wipe_retry",
      JSON.stringify({ message: "stale wipe", targetEpoch: "stale-epoch-999" }),
    );
    await act(async () => {
      await getStore().deleteProfile(profileDId);
    });
    expect(getStore().activeProfileId).toBe("default");
    expect(getStore().initState).toBe("ready");
    expect(getStore().pendingWipeUnbound).toBe(false);
    expect(getStore().initError).toBeNull();
    expect(localStorage.getItem("pigeon_pending_wipe_retry")).toBeNull();
  });

  it("R2-P2-04: webDbInvoke profile_delete reloads registry after async deleteDatabase to preserve concurrent tab edits", async () => {
    const fakeIdb = {
      open(name: string) {
        const req = {
          result: {
            objectStoreNames: { contains: () => true },
            close: () => {},
          } as unknown as IDBDatabase,
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onupgradeneeded: null as ((ev: Event) => void) | null,
          onblocked: null as ((ev: Event) => void) | null,
          error: null,
        };
        queueMicrotask(() => {
          void name;
          req.onsuccess?.({} as Event);
        });
        return req as unknown as IDBOpenDBRequest;
      },
      deleteDatabase(name: string) {
        const req = {
          onsuccess: null as ((ev: Event) => void) | null,
          onerror: null as ((ev: Event) => void) | null,
          onblocked: null as ((ev: Event) => void) | null,
          error: null,
        };
        queueMicrotask(() => {
          // Simulate another tab renaming "default" and adding Profile C while deleteDatabase awaits!
          if (name.startsWith("pigeon-secure-db-v1:")) {
            const raw = localStorage.getItem("pigeon_profiles_v1");
            if (raw) {
              const reg = JSON.parse(raw) as {
                v: number;
                activeProfileId: string;
                profiles: Array<{ id: string; label: string; fingerprintPrefix: null; createdAt: number; lastUsedAt: number }>;
              };
              const def = reg.profiles.find((p) => p.id === "default");
              if (def) def.label = "ConcurrentRename";
              reg.profiles.push({
                id: "p_concurrent01",
                label: "ConcurrentTabProfile",
                fingerprintPrefix: null,
                createdAt: 1,
                lastUsedAt: 1,
              });
              localStorage.setItem("pigeon_profiles_v1", JSON.stringify(reg));
            }
          }
          req.onsuccess?.({} as Event);
        });
        return req as unknown as IDBOpenDBRequest;
      },
    };
    vi.stubGlobal("indexedDB", fakeIdb);

    const profB = (await webDbInvoke("profile_create", { label: "TempB" })) as { id: string };
    const afterDel = (await webDbInvoke("profile_delete", {
      profileId: profB.id,
      rendererId: "r1",
    })) as { profiles: Array<{ id: string; label: string }> };

    expect(afterDel.profiles.some((p) => p.id === profB.id)).toBe(false);
    expect(afterDel.profiles.find((p) => p.id === "default")?.label).toBe("ConcurrentRename");
    expect(afterDel.profiles.find((p) => p.id === "p_concurrent01")?.label).toBe("ConcurrentTabProfile");
  });
});

describe("Large-file flow-control & backpressure retries in StoreProvider.sendFile", () => {
  async function setupOnlineRelayForFileTest() {
    const sockets: FakeRelaySocket[] = [];
    vi.stubGlobal(
      "WebSocket",
      vi.fn(() => {
        const ws = new FakeRelaySocket();
        sockets.push(ws);
        return ws;
      }),
    );

    const peer = await makePeerBundle("对端伙伴", "peer@example.org");
    const ui = await mountStoreProbe();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "发送者",
        email: "sender@example.org",
        passphrase: "FilePass#2026",
        curve: "curve25519",
      });
    });
    let contactId = 0;
    await act(async () => {
      const c = await ui.getStore().addContactFromKey(peer.bundleJson, "对端伙伴");
      contactId = c.id;
    });
    const contact = ui.getStore().contacts.find((c) => c.id === contactId)!;

    await act(async () => {
      ui.getStore().connectRelay("wss://relay-file.example.org", "sec-file");
    });
    const ws = sockets[0];
    await act(async () => {
      ws.emit({ type: "hello", server_name: "密鸽中继", nonce: "n1" });
    });
    await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
    await act(async () => {
      ws.emit({ type: "auth_ok", token: "tok-file", queued: 0, discoverable: true, directory_enabled: true });
    });
    await waitFor(() => expect(ui.getStore().relayStatus).toBe("online"));

    return { ui, ws, contact };
  }

  function makeMultiChunkFile(name = "big-sample.bin", bytesLen = 220 * 1024): File {
    const data = new Uint8Array(bytesLen);
    for (let i = 0; i < data.length; i++) data[i] = (i * 31) & 0xff;
    return new File([data], name, { type: "application/octet-stream" });
  }

  it("recovers cleanly from transient queue_full by retrying exact same msg_id with zero spurious error toasts", async () => {
    const { ui, ws, contact } = await setupOnlineRelayForFileTest();
    const seenSendIds: string[] = [];
    const attemptsByMsgId = new Map<string, number>();
    let rejectedChunkMsgId: string | null = null;

    ws.onSend = (frame) => {
      if (frame.type !== "send") return;
      const msgId = String(frame.msg_id);
      seenSendIds.push(msgId);
      const attempt = (attemptsByMsgId.get(msgId) ?? 0) + 1;
      attemptsByMsgId.set(msgId, attempt);
      queueMicrotask(() => {
        // Packet 1 is manifest; packet 2 is chunk 0 -> inject transient queue_full on its first attempt
        if (attemptsByMsgId.size === 2 && attempt === 1) {
          rejectedChunkMsgId = msgId;
          ws.emit({
            type: "error",
            code: "queue_full",
            op: "send",
            msg_id: msgId,
            message: "recipient offline queue is full",
          });
          return;
        }
        ws.emit({ type: "sent_ack", msg_id: msgId, to: contact.fingerprint, queued: true });
      });
    };

    const file = makeMultiChunkFile("recover-queue-full.bin", 220 * 1024);
    await act(async () => {
      await ui.getStore().sendFile({ contact }, file);
    });

    expect(rejectedChunkMsgId).toBeTruthy();
    expect(attemptsByMsgId.get(rejectedChunkMsgId!)).toBe(2);
    // All 3 packets (manifest + 2 chunks) sent, with chunk 0 retried using the identical msg_id
    expect(attemptsByMsgId.size).toBe(3);
    expect(seenSendIds.filter((id) => id === rejectedChunkMsgId)).toHaveLength(2);
    // Zero spurious error toasts surfaced during automatic backpressure recovery
    expect(ui.getStore().toasts.filter((t) => t.kind === "error")).toHaveLength(0);
    const msgs = ui.getStore().messages[String(contact.id)] ?? [];
    expect(msgs.length).toBe(1);
    expect(msgs[0].status).toBe("queued");
  });

  it("recovers cleanly from rate_limited carrying { op: 'send', msg_id } with zero spurious error toasts", async () => {
    const { ui, ws, contact } = await setupOnlineRelayForFileTest();
    const attemptsByMsgId = new Map<string, number>();
    let rateLimitedMsgId: string | null = null;

    ws.onSend = (frame) => {
      if (frame.type !== "send") return;
      const msgId = String(frame.msg_id);
      const attempt = (attemptsByMsgId.get(msgId) ?? 0) + 1;
      attemptsByMsgId.set(msgId, attempt);
      queueMicrotask(() => {
        // Packet 3 (chunk 1) hits transient rate_limited once, then succeeds
        if (attemptsByMsgId.size === 3 && attempt === 1) {
          rateLimitedMsgId = msgId;
          ws.emit({
            type: "error",
            code: "rate_limited",
            op: "send",
            msg_id: msgId,
            message: "too many messages",
          });
          return;
        }
        ws.emit({ type: "sent_ack", msg_id: msgId, to: contact.fingerprint, queued: false });
      });
    };

    const file = makeMultiChunkFile("recover-rate-limit.bin", 220 * 1024);
    await act(async () => {
      await ui.getStore().sendFile({ contact }, file);
    });

    expect(rateLimitedMsgId).toBeTruthy();
    expect(attemptsByMsgId.get(rateLimitedMsgId!)).toBe(2);
    expect(attemptsByMsgId.size).toBe(3);
    expect(ui.getStore().toasts.filter((t) => t.kind === "error")).toHaveLength(0);
    const msgs = ui.getStore().messages[String(contact.id)] ?? [];
    expect(msgs[0].status).toBe("sent");
  });

  it("aborts immediately during backpressure sleep on cancelFileTransfer and on lock()", async () => {
    const { ui, ws, contact } = await setupOnlineRelayForFileTest();
    let resolveHitBackpressure!: () => void;
    const hitBackpressure = new Promise<void>((resolve) => {
      resolveHitBackpressure = resolve;
    });
    const sendCounts = new Map<string, number>();

    ws.onSend = (frame) => {
      if (frame.type !== "send") return;
      const msgId = String(frame.msg_id);
      const attempt = (sendCounts.get(msgId) ?? 0) + 1;
      sendCounts.set(msgId, attempt);
      queueMicrotask(() => {
        if (sendCounts.size === 1) {
          ws.emit({ type: "sent_ack", msg_id: msgId, to: contact.fingerprint, queued: false });
        } else {
          ws.emit({ type: "error", code: "queue_full", op: "send", msg_id: msgId, message: "queue full" });
          resolveHitBackpressure();
        }
      });
    };

    // Sub-case 1: cancelFileTransfer during backpressure sleep
    const sendPromise1 = ui.getStore().sendFile({ contact }, makeMultiChunkFile("abort-cancel.bin", 220 * 1024));
    await hitBackpressure;
    const t0 = Date.now();
    const activeKeys = Object.keys(ui.getStore().fileTransfers);
    expect(activeKeys.length).toBeGreaterThan(0);
    act(() => {
      ui.getStore().cancelFileTransfer(activeKeys[0]);
    });
    await expect(sendPromise1).rejects.toThrow("已取消上传");
    expect(Date.now() - t0).toBeLessThan(350);

    // Sub-case 2: lock() during backpressure sleep
    sendCounts.clear();
    let resolveHitBackpressure2!: () => void;
    const hitBackpressure2 = new Promise<void>((resolve) => {
      resolveHitBackpressure2 = resolve;
    });
    ws.onSend = (frame) => {
      if (frame.type !== "send") return;
      const msgId = String(frame.msg_id);
      const attempt = (sendCounts.get(msgId) ?? 0) + 1;
      sendCounts.set(msgId, attempt);
      queueMicrotask(() => {
        if (sendCounts.size === 1) {
          ws.emit({ type: "sent_ack", msg_id: msgId, to: contact.fingerprint, queued: false });
        } else {
          ws.emit({ type: "error", code: "queue_full", op: "send", msg_id: msgId, message: "queue full" });
          resolveHitBackpressure2();
        }
      });
    };

    const sendPromise2 = ui.getStore().sendFile({ contact }, makeMultiChunkFile("abort-lock.bin", 220 * 1024));
    await hitBackpressure2;
    const t1 = Date.now();
    act(() => {
      ui.getStore().lock();
    });
    await expect(sendPromise2).rejects.toThrow("已取消上传");
    expect(Date.now() - t1).toBeLessThan(350);
  });

  it("surfaces clear Chinese error message when queue_full persists past the 45s wait budget", async () => {
    const { ui, ws, contact } = await setupOnlineRelayForFileTest();
    let packetIndex = 0;
    const chunkAttempts = new Map<string, number>();

    ws.onSend = (frame) => {
      if (frame.type !== "send") return;
      const msgId = String(frame.msg_id);
      if (!chunkAttempts.has(msgId)) packetIndex += 1;
      chunkAttempts.set(msgId, (chunkAttempts.get(msgId) ?? 0) + 1);
      queueMicrotask(() => {
        if (packetIndex === 1) {
          // Manifest succeeds
          ws.emit({ type: "sent_ack", msg_id: msgId, to: contact.fingerprint, queued: true });
        } else {
          // Chunk 0 permanently receives queue_full
          ws.emit({ type: "error", code: "queue_full", op: "send", msg_id: msgId, message: "recipient queue full" });
        }
      });
    };

    // Sanity check typed PacketSendError class directly
    const typedErr = new PacketSendError("queue full", { code: "queue_full", serverMessage: "full" });
    expect(typedErr.retryable).toBe(true);
    expect(typedErr.code).toBe("queue_full");

    vi.useFakeTimers();
    let settledError: unknown = null;
    const sendPromise = ui
      .getStore()
      .sendFile({ contact }, makeMultiChunkFile("budget-exhausted.bin", 220 * 1024))
      .catch((err) => {
        settledError = err;
      });

    // Advance fake timers cleanly until the 45_000ms queue_full retry budget is exhausted
    for (let step = 0; step < 60 && !settledError; step++) {
      await vi.advanceTimersByTimeAsync(1000);
    }
    await sendPromise;
    vi.useRealTimers();

    expect(settledError).toBeInstanceOf(Error);
    expect((settledError as Error).message).toBe(
      "对方离线队列已满，暂无法继续接收更多分片；请待对方上线同步后再点击重试，或改用离线加密文件传输",
    );
    // Verify multiple retries happened on the exact same chunk msg_id before exhausting the 45s budget
    const counts = [...chunkAttempts.values()];
    expect(counts[1]).toBeGreaterThanOrEqual(10);
  });
});

describe("Phase 2: SettingsView keystore backend posture badges & honest fallback copy", () => {
  it("renders distinct hardware/OS keystore badges and honest fallback copy for all 8 backend kinds", async () => {
    const cases: Array<{
      backend:
        | "ios_keychain"
        | "macos_keychain"
        | "android_keystore_strongbox"
        | "android_keystore_tee"
        | "windows_dpapi"
        | "linux_secret_service"
        | "file_fallback_0600"
        | "web_browser_none";
      tone: "ok" | "warn";
      badge: string;
      text: string;
      backupExcluded: boolean;
    }> = [
      {
        backend: "ios_keychain",
        tone: "ok",
        badge: "系统密钥库",
        text: "iOS Keychain",
        backupExcluded: true,
      },
      {
        backend: "macos_keychain",
        tone: "ok",
        badge: "系统密钥库",
        text: "macOS Keychain",
        backupExcluded: true,
      },
      {
        backend: "android_keystore_strongbox",
        tone: "ok",
        badge: "StrongBox 硬件级",
        text: "StrongBox",
        backupExcluded: true,
      },
      {
        backend: "android_keystore_tee",
        tone: "ok",
        badge: "TEE 硬件级",
        text: "TEE 可信执行环境",
        backupExcluded: true,
      },
      {
        backend: "windows_dpapi",
        tone: "ok",
        badge: "系统密钥库",
        text: "Windows DPAPI",
        backupExcluded: false,
      },
      {
        backend: "linux_secret_service",
        tone: "ok",
        badge: "系统密钥库",
        text: "Linux Secret Service",
        backupExcluded: false,
      },
      {
        backend: "file_fallback_0600",
        tone: "warn",
        badge: "降级文件模式",
        text: "0600 文件回退",
        backupExcluded: false,
      },
      {
        backend: "web_browser_none",
        tone: "warn",
        badge: "无硬件密钥库",
        text: "浏览器无硬件密钥库",
        backupExcluded: false,
      },
    ];

    // 复用一次真实身份创建（完整 Argon2id + OpenPGP/PQ 密钥流程），逐项卸载/重挂 SettingsView 并返回新的 security_posture 响应以隔离全部 8 种后端断言
    let activeCase = cases[0];
    let postureCalls = 0;
    const origInvoke = activeMock.invoke.bind(activeMock);
    activeMock.invoke = async (cmd, args) => {
      if (cmd === "security_posture") {
        postureCalls += 1;
        return {
          ramEncryptedCustody: activeCase.backend !== "web_browser_none",
          kdfDefault: "ARGON2ID",
          coreDumpDisabled: activeCase.backend !== "web_browser_none",
          dumpableDisabled: activeCase.backend === "linux_secret_service",
          debuggerAttachBlocked: false,
          mlockSupported: activeCase.backend !== "web_browser_none",
          backupExcluded: activeCase.backupExcluded,
          keystoreBackend: activeCase.backend,
        };
      }
      return origInvoke(cmd, args);
    };

    let storeRef!: ReturnType<typeof useStore>;
    function StoreTap() {
      storeRef = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <StoreTap />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef?.ready).toBe(true));
    await act(async () => {
      await storeRef.createIdentity({
        name: "PostureUser",
        email: "posture@example.org",
        passphrase: "PosturePass#2026",
        curve: "curve25519",
      });
    });
    await waitFor(() => expect(storeRef.securityPosture?.keystoreBackend).toBe(cases[0].backend));

    for (const item of cases) {
      activeCase = item;
      const callsBefore = postureCalls;
      act(() => {
        storeRef.setView({ type: "settings" });
      });

      await waitFor(() => {
        expect(postureCalls, item.backend).toBeGreaterThan(callsBefore);
        expect(storeRef.securityPosture?.keystoreBackend, item.backend).toBe(item.backend);
        expect(screen.getByTestId("settings-keystore-badge"), item.backend).toBeTruthy();
      });

      const badge = screen.getByTestId("settings-keystore-badge");
      const panel = screen.getByTestId("settings-security-posture");
      expect(badge.getAttribute("data-tone"), item.backend).toBe(item.tone);
      expect(badge.textContent, item.backend).toBe(item.badge);
      expect(panel.textContent, item.backend).toContain(item.text);
      if (item.backupExcluded) {
        expect(panel.textContent, item.backend).toContain("已排除系统云备份");
      } else {
        expect(panel.textContent, item.backend).not.toContain("已排除系统云备份");
      }

      act(() => {
        storeRef.setView(null);
      });
      await waitFor(() => expect(screen.queryByTestId("settings-keystore-badge"), item.backend).toBeNull());
    }
  }, 30000);

  it("P1-4: refreshes securityPosture after createIdentity and opening SettingsView so fallback never shows a stale green badge", async () => {
    cleanup();
    localStorage.clear();
    let liveBackend: "macos_keychain" | "file_fallback_0600" = "macos_keychain";
    activeMock = createMockTauriDb();
    const origInvoke = activeMock.invoke.bind(activeMock);
    activeMock.invoke = async (cmd, args) => {
      if (cmd === "security_posture") {
        return {
          ramEncryptedCustody: true,
          kdfDefault: "ARGON2ID",
          coreDumpDisabled: true,
          dumpableDisabled: false,
          debuggerAttachBlocked: false,
          mlockSupported: true,
          backupExcluded: true,
          keystoreBackend: liveBackend,
        };
      }
      const res = await origInvoke(cmd, args);
      if (cmd === "identity_create_if_empty") {
        // Simulate put/read-back fallback happening during identity creation
        liveBackend = "file_fallback_0600";
      }
      return res;
    };

    let storeRef!: ReturnType<typeof useStore>;
    function StoreTap() {
      storeRef = useStore();
      return null;
    }

    render(
      <StoreProvider>
        <StoreTap />
        <AppInner />
      </StoreProvider>,
    );
    await waitFor(() => expect(storeRef?.ready).toBe(true));
    expect(storeRef.securityPosture?.keystoreBackend).toBe("macos_keychain");

    await act(async () => {
      await storeRef.createIdentity({
        name: "FallbackRefreshUser",
        email: "fr@example.org",
        passphrase: "FrPass#2026",
        curve: "curve25519",
      });
    });

    // Store must have refreshed securityPosture immediately after createIdentity
    await waitFor(() => expect(storeRef.securityPosture?.keystoreBackend).toBe("file_fallback_0600"));

    // Navigating to SettingsView must show honest amber warning badge, never stale green!
    act(() => {
      storeRef.setView({ type: "settings" });
    });
    await waitFor(() => expect(screen.getByTestId("settings-keystore-badge")).toBeTruthy());
    const badge = screen.getByTestId("settings-keystore-badge");
    expect(badge.getAttribute("data-tone")).toBe("warn");
    expect(badge.textContent).toBe("降级文件模式");
    expect(screen.getByTestId("settings-security-posture").textContent).toContain("0600 文件回退");
  });
});
