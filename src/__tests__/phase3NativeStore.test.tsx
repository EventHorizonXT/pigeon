// @vitest-environment jsdom
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { useEffect } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as pgp from "../lib/pgp";
import { tauri } from "../lib/db";
import { StoreProvider, useStore } from "../lib/store";
import { FAILED_UNLOCK_COUNT_KEY } from "../lib/wipeProtection";
import SettingsView from "../components/SettingsView";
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

describe("Phase 3 StoreProvider native-mode PGP session isolation, A01-A12 audit regressions", () => {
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

  it("A02: completes native lifecycle with ZERO usable private key armor crossing IPC and zero leaked handles", async () => {
    const ui = await mountNativeStore();

    // Observe every IPC return value to verify ZERO usable private key armor leaks (except encrypted backup export)
    const leakedCommands: string[] = [];
    nativeInterceptor = (cmd, args) => {
      const p = activeMock.invoke(cmd, args);
      return p.then((res) => {
        if (cmd !== "core_pgp_export_protected_private_key") {
          const serialized = JSON.stringify(res ?? null);
          if (serialized.includes("BEGIN PGP PRIVATE KEY BLOCK")) {
            leakedCommands.push(cmd);
          }
        }
        return res;
      });
    };

    // 1) Create identity in native mode (opaque handles, redacted Identity)
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "NativeOwner",
        email: "owner@pigeon.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
        wipePassphrase: "BackupPass#2026",
        failedWipeLimit: 3,
      });
    });
    const origFpr = activeMock.db.identity!.fingerprint;
    const origPub = activeMock.db.identity!.publicKey;
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    expect(ui.getStore().unlocked).toBe(true);
    expect(pgp.isUnlocked()).toBe(true);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(true);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
    expect(activeMock.db.pgpSessionStatus().pendingKeyCount).toBe(0);

    // Direct native private key export writes straight from storage using live session auth without returning armor to JS (R2-P0-01)
    const preDialogGuard = pgp.captureActiveSessionGuard();
    await pgp.exportIdentityPrivateKeyToPath("/tmp/native-export-test.asc", preDialogGuard);
    expect(activeMock.db.exportedPrivateKeyFiles.get("/tmp/native-export-test.asc")).toContain(
      "BEGIN PGP PRIVATE KEY BLOCK",
    );
    // Relative path & app-dir .vault_seal.key destination must be rejected
    await expect(pgp.exportIdentityPrivateKeyToPath("relative.asc")).rejects.toThrow(/绝对路径/);
    await expect(pgp.exportIdentityPrivateKeyToPath("/tmp/.pigeon_app_dir/.vault_seal.key")).rejects.toThrow(/应用数据目录/);

    // Full encrypted backup export uses exportProtectedPrivateKey (encrypted ciphertext only)
    const backupJson = await ui.getStore().exportFullBackup("BackupZip#2026");
    expect(backupJson).toContain('"pigeon-full-backup"');

    // 2) Lock -> locked export & stale pre-dialog guard MUST fail (R2-P0-01) & stateless armored signing MUST reject STORED_KEY_SENTINEL (R2-P0-02)
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));
    expect(pgp.isUnlocked()).toBe(false);
    await expect(pgp.exportIdentityPrivateKeyToPath("/tmp/locked-export-should-fail.asc", preDialogGuard)).rejects.toThrow(
      /未解锁|锁定/,
    );
    expect(activeMock.db.exportedPrivateKeyFiles.has("/tmp/locked-export-should-fail.asc")).toBe(false);
    await expect(
      pgp.signDetachedWithPrivateKeyB64(new Uint8Array([1, 2, 3]), pgp.STORED_KEY_SENTINEL, ""),
    ).rejects.toThrow(/禁止/);
    await expect(
      pgp.encryptAndSignWithKey("hi", origPub, pgp.STORED_KEY_SENTINEL, ""),
    ).rejects.toThrow(/禁止/);

    await act(async () => {
      await ui.getStore().unlock("MainPass#2026");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    // Even after re-unlocking, a pre-dialog guard captured before lock MUST still reject!
    await expect(
      pgp.exportIdentityPrivateKeyToPath("/tmp/stale-dialog-guard.asc", preDialogGuard),
    ).rejects.toThrow(pgp.StaleUnlockSessionError);
    expect(activeMock.db.exportedPrivateKeyFiles.has("/tmp/stale-dialog-guard.asc")).toBe(false);

    await act(async () => {
      await ui.getStore().changePass("MainPass#2026", "");
    });
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    expect(activeMock.db.pgpSessionStatus().pendingKeyCount).toBe(0);

    await act(async () => {
      await ui.getStore().changePass("", "RotatedPass#2026");
      await ui.getStore().setWipePassphrase("RotatedPass#2026", "BackupPass#2026");
    });
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
    expect(activeMock.db.pgpSessionStatus().pendingKeyCount).toBe(0);

    // 3) Lock and trigger backup passphrase reset -> exercises atomic pre-mutation lock_all_now +
    //    floor resync + opaque replacement owner/peer handles & cleanup
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));

    await act(async () => {
      await ui.getStore().unlock("BackupPass#2026");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(pgp.isUnlocked()).toBe(true);
    expect(activeMock.db.identity).not.toBeNull();
    expect(activeMock.db.identity!.fingerprint).not.toBe(origFpr);
    expect(ui.getStore().identity!.privateKey).toBe(pgp.STORED_KEY_SENTINEL);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(true);
    expect(activeMock.db.pgpSessionStatus().fingerprint).toBe(activeMock.db.identity!.fingerprint);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
    expect(activeMock.db.pgpSessionStatus().pendingKeyCount).toBe(0);
    expect(leakedCommands).toEqual([]);
  }, 60000);

  it("A01: delayed passphrase_mismatch at threshold 2/3 after lock() MUST cancel with 0 counter change and 0 reset", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "ThresholdOwner",
        email: "thresh@pigeon.test",
        passphrase: "RightPass#2026",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    const origFpr = activeMock.db.identity!.fingerprint;
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));

    // Reach 2 prior failures (one away from limit=3)
    await expect(ui.getStore().unlock("Wrong1#2026")).rejects.toThrow();
    await expect(ui.getStore().unlock("Wrong2#2026")).rejects.toThrow();
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("2");

    // Hold the 3rd core_pgp_stage_decrypt mismatch response while lock() is called and acknowledged
    let releaseStage!: () => void;
    let notifyStageHeld!: () => void;
    const stageHeld = new Promise<void>((r) => {
      notifyStageHeld = r;
    });
    let heldOnce = false;

    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_stage_decrypt" && !heldOnce) {
        heldOnce = true;
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              notifyStageHeld();
              releaseStage = () => resolve(res);
            }),
        );
      }
      return undefined;
    };

    const thirdAttempt = ui.getStore().unlock("Wrong3#2026");
    await stageHeld;

    // Lock UI + wait for native lock acknowledgement BEFORE releasing delayed mismatch response
    act(() => ui.getStore().lock());
    await pgp.lockIdentityAsync();
    releaseStage();

    await expect(thirdAttempt).rejects.toThrow(/已被锁定/);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("2");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
  }, 60000);

  it("discards uncommitted staged native handle cleanly when lock() cancels unlock mid-flight", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "CancelOwner",
        email: "cancel@pigeon.test",
        passphrase: "CancelPass#2026",
        curve: "curve25519",
      });
    });
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));

    let releasePartialList!: () => void;
    let notifyPaused!: () => void;
    const paused = new Promise<void>((r) => {
      notifyPaused = r;
    });

    nativeInterceptor = (cmd) => {
      if (cmd === "partial_list") {
        notifyPaused();
        return new Promise<unknown>((resolve) => {
          releasePartialList = () => resolve(activeMock.invoke("partial_list"));
        });
      }
      return undefined;
    };

    const unlockPromise = ui.getStore().unlock("CancelPass#2026");
    await paused;
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(1);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);

    act(() => ui.getStore().lock());
    releasePartialList();

    await expect(unlockPromise).rejects.toThrow("已被锁定");
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
  }, 60000);

  it("A04 & A08 & A09 & A10 & A11: handles lost/malformed commit, malformed stage, failed lock, renderer reload, held decrypt, and strict outcome schemas", async () => {
    const gen = await pgp.generateIdentity({ name: "RaceA", email: "a@pigeon.test", passphrase: "PassA#1" });
    const genB = await pgp.generateIdentity({ name: "RaceB", email: "b@pigeon.test", passphrase: "PassB#2" });

    // A11: Strict mutually-exclusive outcome schema checks (contradictory/malformed MUST NOT become PassphraseMismatchError)
    for (const badOutcome of [
      { status: "ok", value: null, reason: "contradictory" },
      { status: "ok", value: 123 },
      { status: "passphrase_mismatch", value: null, reason: "extra-value" },
      { status: "corrupted", value: "x", reason: "extra-value" },
      { status: "passphrase_mismatch", reason: "" },
    ]) {
      nativeInterceptor = (cmd) => (cmd === "core_pgp_verify_passphrase" ? Promise.resolve(badOutcome) : undefined);
      let caught: unknown = null;
      try {
        await pgp.verifyPassphraseLocal(gen.privateKey, "PassA#1");
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(Error);
      expect(pgp.isPassphraseMismatchError(caught)).toBe(false);
    }
    nativeInterceptor = null;

    // A04(a): Lost commit reply (backend commits, transport throws) -> surgical revoke clears active session
    const hLost = await pgp.decryptPrivateKeyLocal(gen.privateKey, "PassA#1");
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_commit_staged") {
        return activeMock.invoke(cmd, args).then(() => {
          throw new Error("IPC transport dropped reply");
        });
      }
      return undefined;
    };
    await expect(pgp.commitUnlockedPrivateKey(hLost)).rejects.toThrow("IPC transport dropped reply");
    nativeInterceptor = null;
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);

    // A04(b): Malformed stage reply after backend succeeded -> discard_staged_for_gen leaves 0 staged handles
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_stage_decrypt") {
        return activeMock.invoke(cmd, args).then(() => ({ status: "ok", value: { handleId: 999 } }));
      }
      return undefined;
    };
    await expect(pgp.decryptPrivateKeyLocal(gen.privateKey, "PassA#1")).rejects.toThrow();
    nativeInterceptor = null;
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);

    // A09: Concurrent out-of-order commits serialize and older handle cannot overwrite newer committed handle
    const hA = await pgp.decryptPrivateKeyLocal(gen.privateKey, "PassA#1");
    const hB = await pgp.decryptPrivateKeyLocal(genB.privateKey, "PassB#2");
    await pgp.commitUnlockedPrivateKey(hB);
    expect(activeMock.db.pgpSessionStatus().fingerprint).toBe(genB.fingerprint);
    await expect(pgp.commitUnlockedPrivateKey(hA)).rejects.toThrow();
    // Crucial A09 assertion: failed commit of hA surgically revoked ONLY hA's token and preserved active hB!
    expect(pgp.isUnlocked()).toBe(true);
    expect(pgp.unlockedFpr()).toBe(genB.fingerprint);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(true);
    expect(activeMock.db.pgpSessionStatus().fingerprint).toBe(genB.fingerprint);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);

    // A10: Held decrypt_from reply arriving after acknowledged lock MUST throw and NEVER return plaintext
    const ct = await pgp.encryptFor("secret-plaintext-a10", genB.publicKey);
    let releaseDecrypt!: () => void;
    let notifyDecryptHeld!: () => void;
    const decryptHeld = new Promise<void>((r) => {
      notifyDecryptHeld = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_decrypt_from") {
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              notifyDecryptHeld();
              releaseDecrypt = () => resolve(res);
            }),
        );
      }
      return undefined;
    };
    const decPromise = pgp.decryptFrom(ct, genB.publicKey);
    await decryptHeld;
    nativeInterceptor = null;
    await pgp.lockIdentityAsync();
    releaseDecrypt();
    await expect(decPromise).rejects.toThrow(/已锁定/);

    // A04(c): Rejected core_pgp_lock enters unsyncedLock fail-closed state refusing all new operations until confirmed re-sync
    nativeInterceptor = (cmd) => {
      if (cmd === "core_pgp_lock") return Promise.reject(new Error("simulated lock IPC failure"));
      return undefined;
    };
    await expect(pgp.lockIdentityAsync()).rejects.toThrow("simulated lock IPC failure");
    nativeInterceptor = null;
    await expect(pgp.decryptPrivateKeyLocal(gen.privateKey, "PassA#1")).rejects.toThrow(/同步|锁定/);

    // A08: Re-initializing renderer session cleanly resyncs floor & clears unsyncedLock
    const prevRenderer = activeMock.db.pgpSessionStatus().activeRendererId;
    await pgp.initNativeSession(true);
    expect(activeMock.db.pgpSessionStatus().activeRendererId).not.toBe(prevRenderer);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    const freshGen = await pgp.generateIdentity({ name: "PostReload", email: "r@pigeon.test", passphrase: "Reload#1" });
    await pgp.unlockIdentity(freshGen.privateKey, "Reload#1");
    expect(pgp.isUnlocked()).toBe(true);
  }, 60000);

  it("A12: lock() during replacement keygen OR changePass pre-write await aborts with ZERO post-lock writes", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "A12Owner",
        email: "a12@pigeon.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
        wipePassphrase: "BackupPass#2026",
      });
    });

    // 1) Pause changePass during pre-write settings_get(wipe_pass_verifier_v1) -> lock() -> 0 identity_update_guarded writes!
    let updateCalls = 0;
    let releaseSettingsGet!: () => void;
    let notifySettingsPaused!: () => void;
    const settingsPaused = new Promise<void>((r) => {
      notifySettingsPaused = r;
    });
    let settingsGetHits = 0;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "identity_update_guarded") {
        updateCalls += 1;
      }
      if (cmd === "settings_get" && args?.key === "wipe_pass_verifier_v1") {
        settingsGetHits += 1;
        // 2nd hit is the recheckWipe right before identity_update_guarded
        if (settingsGetHits === 2) {
          notifySettingsPaused();
          return new Promise((resolve) => {
            releaseSettingsGet = () => resolve(activeMock.invoke(cmd, args));
          });
        }
      }
      return undefined;
    };
    const changePromise = ui.getStore().changePass("MainPass#2026", "NewPass#2026");
    await settingsPaused;
    act(() => ui.getStore().lock());
    releaseSettingsGet();
    await expect(changePromise).rejects.toThrow(/已被锁定/);
    expect(updateCalls).toBe(0);
    nativeInterceptor = null;

    // 2) Pause replacement reset during owner core_pgp_generate_identity -> lock() -> 0 identity_save / contact_add writes!
    let identitySaveCalls = 0;
    let contactAddCalls = 0;
    let releaseOwnerGen!: () => void;
    let notifyGenPaused!: () => void;
    const genPaused = new Promise<void>((r) => {
      notifyGenPaused = r;
    });
    let genHeld = false;
    nativeInterceptor = (cmd, args) => {
      if (cmd === "identity_save") identitySaveCalls += 1;
      if (cmd === "contact_add") contactAddCalls += 1;
      if (cmd === "core_pgp_generate_identity" && !genHeld) {
        genHeld = true;
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              notifyGenPaused();
              releaseOwnerGen = () => resolve(res);
            }),
        );
      }
      return undefined;
    };
    const resetPromise = ui.getStore().unlock("BackupPass#2026");
    await genPaused;
    act(() => ui.getStore().lock());
    releaseOwnerGen();
    await expect(resetPromise).rejects.toThrow(/已被锁定/);
    expect(identitySaveCalls).toBe(0);
    expect(contactAddCalls).toBe(0);
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);
    expect(activeMock.db.pgpSessionStatus().pendingKeyCount).toBe(0);
  }, 60000);

  it("A03: partial cleanup error after pre-mutation PGP lock immediately syncs JS locked state and floor/rev", async () => {
    const gen = await pgp.generateIdentity({ name: "PartialA03", email: "a03@pigeon.test", passphrase: "Pass#2026" });
    await pgp.unlockIdentity(gen.privateKey, "Pass#2026");
    expect(pgp.isUnlocked()).toBe(true);
    const statusBefore = activeMock.db.pgpSessionStatus();
    expect(statusBefore.unlocked).toBe(true);

    nativeInterceptor = (cmd) => {
      if (cmd === "secure_shred_all") {
        // Simulate Rust A03: lock_all_now succeeded first, then file cleanup failed partially
        return activeMock.invoke("secure_shred_all", {}).then((res) => {
          const locked = res as { floor: number; sessionRev: number };
          throw new Error(
            `PARTIAL_CLEANUP_AFTER_PGP_LOCK(floor=${locked.floor},rev=${locked.sessionRev}): simulated staging dir error`,
          );
        });
      }
      return undefined;
    };

    await expect(tauri.secureShredAll()).rejects.toThrow(/PARTIAL_CLEANUP_AFTER_PGP_LOCK/);
    nativeInterceptor = null;
    // JS AND backend MUST both be locked and resynced immediately!
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);

    // Subsequent fresh key unlock works cleanly without floor/rev drift
    const gen2 = await pgp.generateIdentity({ name: "AfterPartial", email: "p2@pigeon.test", passphrase: "Pass2#2026" });
    await pgp.unlockIdentity(gen2.privateKey, "Pass2#2026");
    expect(pgp.isUnlocked()).toBe(true);
  }, 60000);

  it("R2-P1-01: cancellation during peer #2 generation or atomic commit failure leaves 0 replacement rows in storage", async () => {
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "AtomicOwner",
        email: "atomic@pigeon.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
        wipePassphrase: "BackupReset#2026",
        failedWipeLimit: 3,
      });
    });
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));

    // Scenario A: Pause at peer #2 generation (3rd core_pgp_generate_identity: #1=owner, #2=peer1, #3=peer2), lock -> 0 rows persisted!
    let genCount = 0;
    let releasePeer2!: () => void;
    let notifyPeer2!: () => void;
    const peer2Started = new Promise<void>((r) => {
      notifyPeer2 = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_generate_identity") {
        genCount += 1;
        if (genCount === 3) {
          notifyPeer2();
          return new Promise((resolve, reject) => {
            releasePeer2 = () => {
              activeMock.invoke(cmd, args).then(resolve, reject);
            };
          });
        }
      }
      return undefined;
    };

    const resetAttempt = ui.getStore().unlock("BackupReset#2026");
    await peer2Started;
    act(() => ui.getStore().lock());
    await pgp.lockIdentityAsync();
    releasePeer2();

    await expect(resetAttempt).rejects.toThrow();
    nativeInterceptor = null;
    expect(activeMock.db.identity).toBeNull();
    expect(activeMock.db.contacts.length).toBe(0);
    expect(activeMock.db.messages.length).toBe(0);
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);

    // Scenario B: Recreate identity, inject failure inside commit_replacement_workspace_atomic -> 0 rows persisted!
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "AtomicOwner2",
        email: "atomic2@pigeon.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
        wipePassphrase: "BackupReset#2026",
        failedWipeLimit: 3,
      });
    });
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));

    nativeInterceptor = (cmd) => {
      if (cmd === "commit_replacement_workspace_atomic") {
        return Promise.reject(new Error("simulated SQLite constraint error inside atomic commit"));
      }
      return undefined;
    };
    await expect(ui.getStore().unlock("BackupReset#2026")).rejects.toThrow("simulated SQLite constraint error");
    nativeInterceptor = null;
    expect(activeMock.db.identity).toBeNull();
    expect(activeMock.db.contacts.length).toBe(0);
    expect(activeMock.db.messages.length).toBe(0);
  }, 60000);

  it("R2-P1-02 / R2-P1-03 / R2-P1-05 / R2-P2-01 / R2-P2-02: uncertain stage cleanup, exact +1 rev, post-await cancellation, renderer-scoped reconcile, strict schema", async () => {
    const alice = await pgp.generateIdentity({ name: "AliceR2", email: "a@r2.test", passphrase: "Pass#2026" });
    const bob = await pgp.generateIdentity({ name: "BobR2", email: "b@r2.test", passphrase: "Pass#2026" });

    // 1) R2-P1-02: Keep an independent concurrent stage (Bob), then trigger lost / null / missing-status stage replies for Alice -> 0 leaked Alice stages, Bob preserved!
    const bobStage = await pgp.decryptPrivateKeyLocal(bob.privateKey, "Pass#2026");
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(1);

    for (const mode of ["lost", "null", "missing-status"] as const) {
      nativeInterceptor = (cmd, args) => {
        if (cmd === "core_pgp_stage_decrypt") {
          return activeMock.invoke(cmd, args).then(() => {
            if (mode === "lost") throw new Error("simulated lost stage IPC reply");
            if (mode === "null") return null;
            return { value: { handleId: "orphan" } }; // missing status
          });
        }
        return undefined;
      };
      await expect(pgp.decryptPrivateKeyLocal(alice.privateKey, "Pass#2026")).rejects.toThrow();
      nativeInterceptor = null;
      // Independent Bob stage MUST remain intact, and Alice's leaked stage MUST be cleaned!
      expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(1);
    }

    // 2) R2-P1-05: Held staged sign MUST reject after its exact handle is discarded!
    let releaseStagedSign!: () => void;
    let notifyStagedSign!: () => void;
    const stagedSignStarted = new Promise<void>((r) => {
      notifyStagedSign = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_sign_detached_with_staged") {
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              releaseStagedSign = () => resolve(res);
              notifyStagedSign();
            }),
        );
      }
      return undefined;
    };
    const heldSign = pgp.signDetachedB64WithKey(new Uint8Array([9, 8, 7]), bobStage);
    await stagedSignStarted;
    await pgp.discardLocalPrivateKey(bobStage);
    releaseStagedSign();
    await expect(heldSign).rejects.toThrow(/暂存句柄已释放|已锁定/);
    nativeInterceptor = null;
    expect(activeMock.db.pgpSessionStatus().stagedCount).toBe(0);

    // 3) R2-P1-03: Skipped commit revision (+2 instead of exact +1) MUST be rejected & reconciled cleanly!
    const aliceStage = await pgp.decryptPrivateKeyLocal(alice.privateKey, "Pass#2026");
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_commit_staged") {
        return activeMock.invoke(cmd, args).then((res) => {
          const obj = res as { fingerprint: string; sessionRev: number };
          return { fingerprint: obj.fingerprint, sessionRev: obj.sessionRev + 1 }; // skipped +2!
        });
      }
      return undefined;
    };
    await expect(pgp.commitUnlockedPrivateKey(aliceStage)).rejects.toThrow(/非预期步长/);
    nativeInterceptor = null;
    expect(pgp.isUnlocked()).toBe(false);
    expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false);

    // Clean unlock immediately works afterwards (client & backend revisions are synced!)
    await pgp.unlockIdentity(alice.privateKey, "Pass#2026");
    expect(pgp.isUnlocked()).toBe(true);

    // 4) R2-P1-05: Held changePassphrase and held exportProtectedPrivateKey MUST reject when locked in flight!
    let releaseChange!: () => void;
    let notifyChange!: () => void;
    const changeStarted = new Promise<void>((r) => {
      notifyChange = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_change_passphrase") {
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              releaseChange = () => resolve(res);
              notifyChange();
            }),
        );
      }
      return undefined;
    };
    const heldChange = pgp.changePassphrase(alice.privateKey, "Pass#2026", "NewPass#2026");
    await changeStarted;
    await pgp.lockIdentityAsync();
    releaseChange();
    await expect(heldChange).rejects.toThrow(pgp.StaleUnlockSessionError);
    nativeInterceptor = null;

    // Re-unlock with fresh key to test held exportProtectedPrivateKey across lock
    const carol = await pgp.generateIdentity({ name: "CarolR2", email: "c@r2.test", passphrase: "Pass#2026" });
    await pgp.unlockIdentity(carol.privateKey, "Pass#2026");
    let releaseBackup!: () => void;
    let notifyBackup!: () => void;
    const backupStarted = new Promise<void>((r) => {
      notifyBackup = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_export_protected_private_key") {
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              releaseBackup = () => resolve(res);
              notifyBackup();
            }),
        );
      }
      return undefined;
    };
    const heldBackup = pgp.exportProtectedPrivateKey(carol.privateKey, "Pass#2026", "Backup#2026");
    await backupStarted;
    await pgp.lockIdentityAsync();
    releaseBackup();
    await expect(heldBackup).rejects.toThrow(pgp.StaleUnlockSessionError);
    nativeInterceptor = null;

    // 5) R2-P2-01: Forced initNativeSession(true) remains usable after retired renderer's late commit reply fails reconciliation!
    const dave = await pgp.generateIdentity({ name: "DaveR2", email: "d@r2.test", passphrase: "Pass#2026" });
    const daveStage = await pgp.decryptPrivateKeyLocal(dave.privateKey, "Pass#2026");
    let releaseOldCommit!: () => void;
    let notifyOldCommit!: () => void;
    const oldCommitStarted = new Promise<void>((r) => {
      notifyOldCommit = r;
    });
    nativeInterceptor = (cmd, args) => {
      if (cmd === "core_pgp_commit_staged") {
        return activeMock.invoke(cmd, args).then(
          (res) =>
            new Promise((resolve) => {
              releaseOldCommit = () => resolve(res);
              notifyOldCommit();
            }),
        );
      }
      return undefined;
    };
    const oldCommitPromise = pgp.commitUnlockedPrivateKey(daveStage);
    await oldCommitStarted;
    // Force renderer re-initialization while old commit is held
    nativeInterceptor = null;
    await pgp.initNativeSession(true);
    // Now release the retired renderer's commit reply (its revoke_commit_or_staged will fail against retired rid)
    releaseOldCommit();
    await expect(oldCommitPromise).rejects.toThrow();
    // Newly initialized renderer MUST STILL be usable (NOT poisoned by unsyncedLock)!
    const freshKey = await pgp.generateIdentity({ name: "FreshAfterReinit", email: "f@r2.test", passphrase: "Pass#2026" });
    expect(freshKey.privateKey.startsWith(pgp.PENDING_KEY_HANDLE_PREFIX)).toBe(true);

    // 6) R2-P2-02: Mismatch response with extra unknown field MUST reject as ordinary Error (NOT PassphraseMismatchError, 0 counter increment)!
    nativeInterceptor = (cmd) => {
      if (cmd === "core_pgp_verify_passphrase") {
        return Promise.resolve({ status: "passphrase_mismatch", reason: "wrong", extra: true });
      }
      return undefined;
    };
    let extraErr: unknown = null;
    try {
      await pgp.verifyPassphraseLocal(freshKey.privateKey, "wrong");
    } catch (e) {
      extraErr = e;
    }
    nativeInterceptor = null;
    expect(extraErr).toBeInstanceOf(Error);
    expect(pgp.isPassphraseMismatchError(extraErr)).toBe(false);
  }, 60000);

  it("R3-P1-02 / R3-P2-01 / R3-P2-02: mock residual workspace rejection, structured corrupted zero-increment, and platform-aware SettingsView banner", async () => {
    // 1) R3-P1-02: mockTauriDb rejects commit_replacement_workspace_atomic when [0, 1, 1] residual rows exist
    const c = (await activeMock.invoke("contact_add", {
      contact: { name: "Leftover", publicKey: "pk", fingerprint: "aa".repeat(20), verified: false, createdAt: 1 },
    })) as { id: number };
    await activeMock.invoke("message_add", {
      message: {
        contactId: c.id,
        groupId: null,
        direction: "in",
        body: "leftover",
        msgId: "LEFT1",
        blocks: ["B1"],
        signatureOk: true,
        status: "local",
        senderFpr: "aa".repeat(20),
        createdAt: 2,
      },
    });
    await expect(
      activeMock.invoke("commit_replacement_workspace_atomic", {
        identity: {
          name: "New",
          email: "n@test",
          publicKey: "pk2",
          privateKey: "sk2",
          fingerprint: "bb".repeat(20),
          curve: "curve25519",
          hasPassphrase: true,
          createdAt: 3,
        },
        settingsEntries: [],
        contacts: [],
        expectedEpoch: "__EMPTY__",
      }),
    ).rejects.toThrow(/工作区非空|残留/);
    expect(activeMock.db.identity).toBeNull();
    expect(activeMock.db.contacts.length).toBe(1);
    expect(activeMock.db.messages.length).toBe(1);
    activeMock.reset();

    // 2) R3-P2-01: StoreProvider records 0 failure increments when core_pgp_stage_decrypt returns structured corrupted
    const ui = await mountNativeStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "SealedCheck",
        email: "sealed@pigeon.test",
        passphrase: "MainPass#2026",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });
    act(() => ui.getStore().lock());
    await waitFor(() => expect(activeMock.db.pgpSessionStatus().unlocked).toBe(false));
    nativeInterceptor = (cmd) => {
      if (cmd === "core_pgp_stage_decrypt") {
        return Promise.resolve({ status: "corrupted", reason: "本地封装私钥认证失败或已损坏" });
      }
      return undefined;
    };
    await expect(ui.getStore().unlock("MainPass#2026")).rejects.toThrow(/本地封装私钥认证失败或已损坏/);
    nativeInterceptor = null;
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");

    // 3) R3-P2-02: SettingsView identity panel displays native sealing notice on native bridge (NOT legacy plaintext-in-db warning)
    await act(async () => {
      await ui.getStore().unlock("MainPass#2026");
      await ui.getStore().changePass("MainPass#2026", "");
    });
    ui.unmount();

    const nativeRendered = render(
      <StoreProvider>
        <SettingsView />
      </StoreProvider>,
    );
    await waitFor(() => expect(nativeRendered.container.textContent).toContain("设备本地密钥封装存储"));
    expect(nativeRendered.container.textContent).not.toContain("当前私钥以明文保存在本机数据库中");
    nativeRendered.unmount();

    // On Web (without __TAURI_INTERNALS__), SettingsView shows browser local storage notice
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    const webRendered = render(
      <StoreProvider>
        <SettingsView />
      </StoreProvider>,
    );
    await waitFor(() => expect(webRendered.container.textContent).toContain("明文保存在本机浏览器存储中"));
    expect(webRendered.container.textContent).not.toContain("设备本地密钥封装存储");
    webRendered.unmount();
  }, 60000);

  it("R5-P1-01: Web StoreProvider rejects single-block mixed armored keys in importIdentityFlow and addContactFromKey with zero persisted mutations", async () => {
    // Switch strictly to Web mode (no __TAURI_INTERNALS__ bridge -> real Web src/lib/pgp.ts path)
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    activeMock.reset();
    pgp.lockIdentity();

    const openpgp = await import("openpgp");
    const owner = await openpgp.generateKey({
      type: "curve25519",
      userIDs: [{ name: "WebOwner", email: "owner@web.test" }],
      passphrase: "OwnerPass#2026",
    });
    const peer = await openpgp.generateKey({
      type: "ecc",
      curve: "nistP256",
      userIDs: [{ name: "WebPeer", email: "peer@web.test" }],
      passphrase: "PeerPass#2026",
    });

    const ownerPrivBytes = (await openpgp.readPrivateKey({ armoredKey: owner.privateKey })).write();
    const ownerPubBytes = (await openpgp.readKey({ armoredKey: owner.publicKey })).write();
    const peerPrivBytes = (await openpgp.readPrivateKey({ armoredKey: peer.privateKey })).write();
    const peerPubBytes = (await openpgp.readKey({ armoredKey: peer.publicKey })).write();

    function u8ToB64(bytes: Uint8Array): string {
      let s = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      return btoa(s);
    }

    function concatU8(a: Uint8Array, b: Uint8Array): Uint8Array {
      const out = new Uint8Array(a.length + b.length);
      out.set(a, 0);
      out.set(b, a.length);
      return out;
    }

    function armorWithCrc(kind: "PUBLIC" | "PRIVATE", bytes: Uint8Array): string {
      let crc = 0xb704ce;
      for (let i = 0; i < bytes.length; i++) {
        crc ^= bytes[i] << 16;
        for (let b = 0; b < 8; b++) {
          crc <<= 1;
          if ((crc & 0x1000000) !== 0) crc ^= 0x1864cfb;
        }
      }
      crc &= 0xffffff;
      const crcB64 = u8ToB64(new Uint8Array([(crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff]));
      const b64 = u8ToB64(bytes).match(/.{1,64}/g)?.join("\n") ?? "";
      return `-----BEGIN PGP ${kind} KEY BLOCK-----\n\n${b64}\n=${crcB64}\n-----END PGP ${kind} KEY BLOCK-----\n`;
    }

    const mixedPrivPlusOwnPub = armorWithCrc("PRIVATE", concatU8(ownerPrivBytes, ownerPubBytes));
    const mixedPrivPlusUnrelatedPub = armorWithCrc("PRIVATE", concatU8(ownerPrivBytes, peerPubBytes));
    const mixedPubPlusPriv = armorWithCrc("PUBLIC", concatU8(peerPubBytes, peerPrivBytes));

    const ui = await mountNativeStore();

    // 1) importIdentityFlow MUST reject single-block private || own_public and private || unrelated_public with 0 identity rows persisted!
    await expect(ui.getStore().importIdentityFlow(mixedPrivPlusOwnPub, "OwnerPass#2026")).rejects.toThrow();
    expect(activeMock.db.identity).toBeNull();
    expect(ui.getStore().identity).toBeNull();

    await expect(ui.getStore().importIdentityFlow(mixedPrivPlusUnrelatedPub, "OwnerPass#2026")).rejects.toThrow();
    expect(activeMock.db.identity).toBeNull();
    expect(ui.getStore().identity).toBeNull();

    // 2) Valid single-key import succeeds cleanly
    await act(async () => {
      await ui.getStore().importIdentityFlow(owner.privateKey, "OwnerPass#2026");
    });
    expect(activeMock.db.identity).not.toBeNull();
    const savedIdBefore = structuredClone(activeMock.db.identity);

    // 3) addContactFromKey MUST reject single-block public || private with 0 contact rows persisted!
    await expect(ui.getStore().addContactFromKey(mixedPubPlusPriv, "MixedPeer")).rejects.toThrow();
    expect(activeMock.db.contacts.length).toBe(0);
    expect(ui.getStore().contacts.length).toBe(0);
    expect(activeMock.db.identity).toEqual(savedIdBefore);

    // 4) Valid single-key contact addition succeeds, and a subsequent mixed contact rejection leaves both identity and existing contact unchanged!
    await act(async () => {
      await ui.getStore().addContactFromKey(peer.publicKey, "ValidPeer");
    });
    expect(activeMock.db.contacts.length).toBe(1);
    const savedContactsBefore = structuredClone(activeMock.db.contacts);

    await expect(ui.getStore().addContactFromKey(mixedPubPlusPriv, "MixedPeerAgain")).rejects.toThrow();
    expect(activeMock.db.contacts).toEqual(savedContactsBefore);
    expect(activeMock.db.identity).toEqual(savedIdBefore);

    ui.unmount();
  }, 60000);
});
