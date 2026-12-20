// @vitest-environment jsdom
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { useEffect } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  b64,
  buildSignedBundle,
  createKeyring,
  KeyringCorruptedError,
  normalizeFpr,
  type BundleV2,
} from "../lib/bundle";
import { splitMessage } from "../lib/envelope";
import { aeadEncrypt, randomSeed } from "../lib/pq";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { sealToBytes } from "../lib/km";
import { sealV2 } from "../lib/seal";
import { StoreProvider, useStore } from "../lib/store";
import { FAILED_UNLOCK_COUNT_KEY } from "../lib/wipeProtection";
import { createMockTauriDb } from "./mockTauriDb";

type Store = ReturnType<typeof useStore>;

let activeMock = createMockTauriDb();
let nativeInterceptor: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown> | undefined) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => {
    if (nativeInterceptor) {
      const intercepted = nativeInterceptor(cmd, args);
      if (intercepted !== undefined) return intercepted;
    }
    return activeMock.invoke(cmd, args);
  },
}));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText: vi.fn().mockResolvedValue(undefined),
  readText: vi.fn().mockResolvedValue(""),
}));

async function mountNativeStore() {
  let latest!: Store;
  function Probe() {
    const s = useStore();
    useEffect(() => {
      latest = s;
    });
    latest = s;
    return null;
  }
  const rendered = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(latest.ready).toBe(true), { timeout: 10000 });
  return { getStore: () => latest, unmount: rendered.unmount };
}

async function makeExternalV2Peer(name: string) {
  const kr = createKeyring();
  const prevTauri = (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  try {
    const gen = await pgp.generateIdentity({ name, email: `${name.toLowerCase()}@peer.test`, curve: "curve25519" });
    const normFpr = normalizeFpr(gen.fingerprint);
    const bundle: BundleV2 = await buildSignedBundle(
      {
        pgpPublic: gen.publicKey,
        pgpFpr: normFpr,
        gen: 1,
        keyring: kr,
      },
      (payload) => pgp.signDetachedWithPrivateKeyB64(payload, gen.privateKey, ""),
    );
    return { name, fpr: normFpr, bundle, keyring: kr, publicKey: gen.publicKey };
  } finally {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = prevTauri;
  }
}

async function deriveBackupTestKey(passphrase: string, salt: Uint8Array, iters: number): Promise<Uint8Array> {
  const raw = new TextEncoder().encode(passphrase);
  const km = await crypto.subtle.importKey("raw", raw as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

describe("Phase 4 native Rust-resident PQ keyring, PigeonSeal v2, and LocalCrypto session isolation", () => {
  beforeEach(async () => {
    activeMock = createMockTauriDb();
    nativeInterceptor = null;
    localStorage.clear();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {
      invoke: (cmd: string, args?: Record<string, unknown>) => activeMock.invoke(cmd, args),
    };
    await pgp.initNativeSession(true);
  });

  afterEach(async () => {
    cleanup();
    nativeInterceptor = null;
    await pgp.lockIdentityAsync().catch(() => {});
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("completes full native lifecycle with ZERO PQ secret keys or localDek crossing IPC, retiring-epoch decrypt, PGA2 chunks, and native+legacy backup import", async () => {
    const ui = await mountNativeStore();

    const secretLeaks: string[] = [];
    const seenCommands = new Set<string>();
    nativeInterceptor = (cmd, args) => {
      seenCommands.add(cmd);
      const p = activeMock.invoke(cmd, args);
      return p.then((res) => {
        const serialized = JSON.stringify(res ?? null);
        for (const forbidden of ['"edSk"', '"mldsaSk"', '"xSk"', '"localDek"']) {
          if (serialized.includes(forbidden)) {
            secretLeaks.push(`${cmd}:${forbidden}`);
          }
        }
        if (cmd !== "core_pgp_export_protected_private_key" && serialized.includes("BEGIN PGP PRIVATE KEY BLOCK")) {
          secretLeaks.push(`${cmd}:PGP_PRIVATE`);
        }
        return res;
      });
    };

    // 1) Create native identity -> both PGP & PQ keys redacted to sentinels
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "AliceNativePQ",
        email: "alice@p4.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
      });
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    expect(ui.getStore().identity!.pqKeys).toBe(pqSession.STORED_PQ_SENTINEL);
    expect(ui.getStore().pqFpr).toMatch(/^[0-9a-f]{64}$/);
    expect(ui.getStore().pqAnchor).toMatch(/^[0-9a-f]{64}$/);
    expect(activeMock.db.pqSessionStatus().unlocked).toBe(true);
    expect(activeMock.db.pqSessionStatus().pendingKeyCount).toBe(0);
    expect(activeMock.db.pqSessionStatus().stagedCount).toBe(0);

    const origFpr = ui.getStore().identity!.fingerprint;
    const origAnchor = ui.getStore().pqAnchor!;
    const origPqFpr = ui.getStore().pqFpr!;

    // 2) Create organization root cert via Rust-resident PQ session
    await act(async () => {
      await ui.getStore().createOrg("PQ Labs");
    });
    expect(ui.getStore().myOrg).toEqual({ org: "PQ Labs", role: "root" });
    expect(seenCommands.has("core_pq_sign_cert")).toBe(true);

    // 3) Add external v2 peer, send SealV2 message, receive SealV2 message encrypted to epoch #1
    const bob = await makeExternalV2Peer("BobV2");
    const bobContact = await act(async () => ui.getStore().addContactFromKey(JSON.stringify(bob.bundle), "BobV2"));

    await act(async () => {
      await ui.getStore().sendMessage(bobContact, "Hello PQ Native SealV2!");
    });
    expect(seenCommands.has("core_pq_seal_v2")).toBe(true);
    expect(seenCommands.has("core_local_encrypt_string")).toBe(true);
    const myEpoch1Bundle = await pqSession.buildBundleWithSession(null, {
      pgpPublic: ui.getStore().identity!.publicKey,
      pgpFpr: origFpr,
      gen: 1,
    });

    // External Bob seals an envelope to Alice's epoch #1
    const bobSealEpoch1 = sealV2(
      "Encrypted-to-Alice-Epoch-1",
      { fpr: bob.fpr, keyring: bob.keyring },
      [{ fpr: normalizeFpr(origFpr), bundle: myEpoch1Bundle }],
      { bundle: bob.bundle },
    );
    const bobBlocks1 = splitMessage(sealToBytes(bobSealEpoch1), { chunkSize: 1200 })
      .map((b) => b.text)
      .join("\n\n");

    // 4) Send offline encrypted file -> writes local PGA2 chunks via Rust-resident localDek!
    const filePayload = new Uint8Array(64 * 1024);
    for (let i = 0; i < filePayload.length; i++) filePayload[i] = (i * 37) & 0xff;
    let sendRes!: Awaited<ReturnType<Store["sendFile"]>>;
    await act(async () => {
      sendRes = await ui.getStore().sendFile(
        { contact: bobContact },
        { name: "report.bin", type: "application/octet-stream", data: filePayload },
        { autoDownloadOffline: false },
      );
    });
    expect(sendRes.storageId).toBeTruthy();
    expect(seenCommands.has("core_local_encrypt_attachment_chunk")).toBe(true);
    expect(seenCommands.has("core_local_decrypt_attachment_chunk")).toBe(true);

    // 5) Rotate KEM epoch atomically -> pqFpr changes, pqAnchor unchanged, AND historical epoch #1 SealV2 still opens!
    await act(async () => {
      await ui.getStore().rotateKeys();
    });
    expect(seenCommands.has("core_pq_stage_rotate_kem")).toBe(true);
    expect(ui.getStore().pqAnchor).toBe(origAnchor);
    expect(ui.getStore().pqFpr).not.toBe(origPqFpr);
    expect(activeMock.db.pqSessionStatus().meta?.gen).toBe(2);
    expect(activeMock.db.pqSessionStatus().stagedCount).toBe(0);
    expect(activeMock.db.pqSessionStatus().pendingKeyCount).toBe(0);

    let pasteRep!: Awaited<ReturnType<Store["receivePaste"]>>;
    await act(async () => {
      pasteRep = await ui.getStore().receivePaste(bobBlocks1, bobContact.id);
    });
    expect(pasteRep.addedCount).toBe(1);
    expect(seenCommands.has("core_pq_open_seal_v2")).toBe(true);
    const msgs = ui.getStore().messages[String(bobContact.id)] ?? [];
    expect(msgs.some((m) => m.body === "Encrypted-to-Alice-Epoch-1" && m.signatureOk)).toBe(true);

    // 6) Change passphrase -> reprotects both PGP & PQ via opaque handles
    await act(async () => {
      await ui.getStore().changePass("MainPass#2026", "RotatedPass#2026");
    });
    expect(seenCommands.has("core_pq_reprotect")).toBe(true);
    expect(ui.getStore().identity!.pqKeys).toBe(pqSession.STORED_PQ_SENTINEL);
    expect(activeMock.db.pqSessionStatus().pendingKeyCount).toBe(0);

    // 7) Export native full backup (ONLY encrypted keyringEnc, zero plaintext secrets)
    const backupJson = await ui.getStore().exportFullBackup("BackupPass#2026");
    expect(seenCommands.has("core_pq_export_protected_keyring")).toBe(true);
    expect(backupJson).toContain('"pigeon-full-backup"');

    // 8) Lock -> revokes BOTH PGP and PQ atomically, then unlock with new passphrase -> batch decrypt messages!
    const pqRevBeforeLock = activeMock.db.pqSessionStatus().pqSessionRev;
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pqSessionStatus().unlocked).toBe(false));
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pqSessionStatus().pqSessionRev).toBeGreaterThan(pqRevBeforeLock);
    expect(pqSession.isPqUnlocked()).toBe(false);

    await act(async () => {
      await ui.getStore().unlock("RotatedPass#2026");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(seenCommands.has("core_local_decrypt_strings_batch")).toBe(true);
    expect((ui.getStore().messages[String(bobContact.id)] ?? []).some((m) => m.body === "Encrypted-to-Alice-Epoch-1")).toBe(
      true,
    );

    // 9) Wipe & restore native backup (keyringEnc format)
    await act(async () => {
      await ui.getStore().wipeData();
    });
    expect(activeMock.db.pqSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);

    await act(async () => {
      await ui.getStore().importFullBackup(backupJson, "BackupPass#2026");
    });
    expect(ui.getStore().identity!.fingerprint).toBe(origFpr);
    expect(ui.getStore().pqAnchor).toBe(origAnchor);
    expect(ui.getStore().myOrg).toEqual({ org: "PQ Labs", role: "root" });
    expect(ui.getStore().identity!.pqKeys).toBe(pqSession.STORED_PQ_SENTINEL);

    // 10) Also verify backward compatibility importing a legacy v2 backup with plaintext `keyring` object
    const legacyKr = createKeyring();
    const prevTauri = (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    const legacyPgp = await pgp.generateIdentity({
      name: "LegacyBak",
      email: "legacy@bak.test",
      passphrase: "LegacyBak#2026",
      curve: "curve25519",
    });
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = prevTauri;
    const salt = randomSeed(16);
    const nonce = randomSeed(24);
    const bakKey = await deriveBackupTestKey("LegacyBak#2026", salt, 10_000);
    const legacyPayload = {
      v: 2,
      kind: "pigeon-full-backup-payload",
      innerPgpMatchesBackupPass: true,
      identity: {
        name: "LegacyBak",
        email: "legacy@bak.test",
        publicKey: legacyPgp.publicKey,
        privateKey: legacyPgp.privateKey,
        fingerprint: legacyPgp.fingerprint,
        curve: "curve25519",
        hasPassphrase: true,
        revokedAt: null,
        createdAt: Date.now(),
      },
      keyring: legacyKr,
      certs: [],
      revocations: [],
      exportedAt: Date.now(),
    };
    const legacyBackupJson = JSON.stringify({
      v: 2,
      kind: "pigeon-full-backup",
      enc: "PBKDF2-SHA256/XChaCha20-Poly1305",
      iters: 10_000,
      salt: b64(salt),
      nonce: b64(nonce),
      ct: b64(aeadEncrypt(bakKey, nonce, new TextEncoder().encode(JSON.stringify(legacyPayload)))),
    });

    await act(async () => {
      await ui.getStore().wipeData();
      await ui.getStore().importFullBackup(legacyBackupJson, "LegacyBak#2026");
    });
    expect(ui.getStore().identity!.fingerprint).toBe(normalizeFpr(legacyPgp.fingerprint));
    expect(ui.getStore().identity!.pqKeys).toBe(pqSession.STORED_PQ_SENTINEL);
    expect(secretLeaks).toEqual([]);
  }, 120000);

  it("fails closed on native IPC errors (zero silent JS fallback) and discards held replies after lock or handle discard", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "RaceGuard",
        email: "race@p4.test",
        passphrase: "RacePass#2026",
        curve: "curve25519",
      });
    });

    // 1) Fail-closed on native IPC rejection for localCrypto & SealV2 (ZERO silent fallback!)
    nativeInterceptor = (cmd) => {
      if (
        cmd === "core_local_encrypt_string" ||
        cmd === "core_local_decrypt_string" ||
        cmd === "core_local_encrypt_attachment_chunk" ||
        cmd === "core_local_decrypt_attachment_chunk" ||
        cmd === "core_pq_seal_v2" ||
        cmd === "core_pq_export_protected_keyring"
      ) {
        return Promise.reject(new Error(`simulated native fault in ${cmd}`));
      }
      return undefined;
    };
    await expect(pqSession.encryptLocalStringWithSession(null, "secret", "msg")).rejects.toThrow(/simulated native fault/);
    await expect(pqSession.decryptLocalStringWithSession(null, "plain", "msg")).rejects.toThrow(/simulated native fault/);
    await expect(
      pqSession.encryptLocalAttachmentChunkWithSession(null, "s1", 0, new Uint8Array([1, 2]), 1),
    ).rejects.toThrow(/simulated native fault/);
    await expect(
      pqSession.decryptLocalAttachmentChunkWithSession(null, "s1", 0, new Uint8Array([1, 2])),
    ).rejects.toThrow(/simulated native fault/);
    await expect(pqSession.exportProtectedKeyring("BackupPass#2026")).rejects.toThrow(/simulated native fault/);

    // 2) Held local decrypt reply resolves AFTER lock() -> MUST throw & deliver zero plaintext!
    nativeInterceptor = null;
    const encCipher = await pqSession.encryptLocalStringWithSession(null, "top-secret-msg", "msg");
    let releaseDecrypt!: (v: unknown) => void;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_local_decrypt_string") {
        const realPromise = activeMock.invoke(cmd, args);
        return new Promise((resolve, reject) => {
          releaseDecrypt = () => realPromise.then(resolve, reject);
        });
      }
      return undefined;
    };
    const inFlightDecrypt = pqSession.decryptLocalStringWithSession(null, encCipher, "msg");
    await waitFor(() => expect(releaseDecrypt).toBeTypeOf("function"));
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pqSessionStatus().unlocked).toBe(false));
    releaseDecrypt(undefined);
    await expect(inFlightDecrypt).rejects.toThrow(/已锁定|已变更|过期|结果已丢弃/);

    // 3) Held staged-handle local decrypt resolves AFTER discardLocalPqHandle() -> MUST throw!
    nativeInterceptor = null;
    const staged = await pqSession.stageUnprotectPqKeyring(pqSession.STORED_PQ_SENTINEL, "RacePass#2026");
    let releaseStagedDecrypt!: () => void;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_local_decrypt_string") {
        const realPromise = activeMock.invoke(cmd, args);
        return new Promise((resolve, reject) => {
          releaseStagedDecrypt = () => realPromise.then(resolve, reject);
        });
      }
      return undefined;
    };
    const inFlightStaged = pqSession.decryptLocalStringWithSession(staged, encCipher, "msg");
    await waitFor(() => expect(releaseStagedDecrypt).toBeTypeOf("function"));
    await pqSession.discardLocalPqHandle(staged);
    releaseStagedDecrypt();
    await expect(inFlightStaged).rejects.toThrow(/已释放|已失效|已锁定|结果已丢弃/);
    expect(activeMock.db.pqSessionStatus().stagedCount).toBe(0);
  }, 60000);

  it("enforces strict IPC schema validation, cancels uncertain stage requests, revokes lost commits, and preserves zero failure increment on corrupted pqKeys", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "SchemaGuard",
        email: "schema@p4.test",
        passphrase: "SchemaPass#2026",
        curve: "curve25519",
      });
      await ui.getStore().setFailedWipeLimit("SchemaPass#2026", 3);
    });
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pqSessionStatus().unlocked).toBe(false));

    // 1) Extra unknown field on core_pq_stage_unprotect triggers cancel_stage_request and leaves 0 staged handles!
    let cancelCalls = 0;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pq_cancel_stage_request") {
        cancelCalls += 1;
        return activeMock.invoke(cmd, args);
      }
      if (cmd === "core_pq_stage_unprotect") {
        return activeMock.invoke(cmd, args).then((real) => ({
          ...(real as Record<string, unknown>),
          extraBogusField: true,
        }));
      }
      return undefined;
    };
    await expect(
      pqSession.stageUnprotectPqKeyring(pqSession.STORED_PQ_SENTINEL, "SchemaPass#2026"),
    ).rejects.toThrow(/未知字段|矛盾/);
    await waitFor(() => expect(cancelCalls).toBe(1));
    await waitFor(() => expect(activeMock.db.pqSessionStatus().stagedCount).toBe(0));

    // 2) Lost/malformed core_pq_commit_staged reply triggers surgical core_pq_revoke_commit_or_staged!
    nativeInterceptor = null;
    const h = await pqSession.stageUnprotectPqKeyring(pqSession.STORED_PQ_SENTINEL, "SchemaPass#2026");
    let revokeCalls = 0;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pq_revoke_commit_or_staged") {
        revokeCalls += 1;
        return activeMock.invoke(cmd, args);
      }
      if (cmd === "core_pq_commit_staged") {
        // Backend commits, but IPC response is tampered/malformed -> client MUST surgically revoke!
        return activeMock.invoke(cmd, args).then(() => ({ meta: h.meta, pqSessionRev: 999999 }));
      }
      return undefined;
    };
    await expect(pqSession.commitUnlockedPqKeyring(h)).rejects.toThrow(/未严格递增|拒绝提交/);
    expect(revokeCalls).toBe(1);
    expect(activeMock.db.pqSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pqSessionStatus().stagedCount).toBe(0);

    // 3) Corrupted stored pqKeys returns structured KeyringCorruptedError with ZERO failed-unlock counter increment!
    nativeInterceptor = null;
    activeMock.db.identity!.pqKeys = "{corrupted-pq-json";
    await expect(
      pqSession.stageUnprotectPqKeyring(pqSession.STORED_PQ_SENTINEL, "SchemaPass#2026"),
    ).rejects.toThrow(KeyringCorruptedError);
    await expect(ui.getStore().unlock("SchemaPass#2026")).rejects.toThrow(/损坏|加载失败/);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");
    expect(activeMock.db.identity).not.toBeNull();
  }, 60000);
});
