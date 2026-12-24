// @vitest-environment jsdom
// P1-01 & NEW-P2-01 回归测试：
// 1. primary_pass_verifier_v1 处于 corrupted 或原生 IPC 不可判定状态时，必须暂停输错计数递增与自动抹除；
// 2. 独立策略：仅 wipe_pass_verifier_v1 损坏而 primary_pass_verifier_v1 完好并明确判定 mismatch 时，
//    正常输错阈值计数照常进行；输入正确主口令时正常解锁并给出非阻塞重新配置提示；
// 3. NEW-P2-01：解锁修复阶段 KDF 在途期间若 lock() 取消解锁，绝不允许晚到的 settings_batch_set_guarded
//    或兼容回退 settings_set 写入落盘，且 UI 与 PGP 保持锁定。
import React from "react";
import { act, cleanup, render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMockTauriDb } from "./mockTauriDb";

let activeMock = createMockTauriDb();
let nativeCoreInterceptor: ((cmd: string, args?: Record<string, unknown>) => Promise<unknown> | undefined) | null = null;

vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (cmd: string, args?: Record<string, unknown>) => {
    if (nativeCoreInterceptor) {
      const intercepted = nativeCoreInterceptor(cmd, args);
      if (intercepted !== undefined) return intercepted;
    }
    return activeMock.invoke(cmd, args);
  },
}));

import * as pgp from "../lib/pgp";
import { encodeAttachmentMessage } from "../lib/fileTransfer";
import { StoreProvider, useStore } from "../lib/store";
import {
  FAILED_UNLOCK_COUNT_KEY,
  FAILED_WIPE_LIMIT_KEY,
  PRIMARY_PASSPHRASE_VERIFIER_KEY,
  WIPE_VERIFIER_KEY,
  createPrimaryPassphraseVerifier,
  createWipeVerifier,
  inspectWipeVerifier,
} from "../lib/wipeProtection";
import { resetWebDbConnection } from "../lib/webDb";

async function mountStore() {
  let store!: ReturnType<typeof useStore>;
  function Probe() {
    store = useStore();
    return null;
  }
  const rendered = render(
    <StoreProvider>
      <Probe />
    </StoreProvider>,
  );
  await waitFor(() => expect(store.ready).toBe(true));
  return { ...rendered, getStore: () => store };
}

describe("P1-01: indeterminate / corrupted verifier safety across WebCrypto and native Tauri IPC", () => {
  beforeEach(async () => {
    activeMock = createMockTauriDb();
    nativeCoreInterceptor = null;
    pgp.lockIdentity();
    localStorage.clear();
    await resetWebDbConnection();
  });

  afterEach(async () => {
    nativeCoreInterceptor = null;
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
    cleanup();
    pgp.lockIdentity();
    await resetWebDbConnection();
  });

  it("suspends counter increments and wipe when primary_pass_verifier_v1 is corrupted, while corrupted wipe_pass_verifier_v1 operates independently (WebCrypto)", async () => {
    const ui = await mountStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Alice",
        email: "alice@test",
        passphrase: "MainSecret#1",
        curve: "curve25519",
        wipePassphrase: "BackupWipe#9",
        failedWipeLimit: 3,
      });
    });
    const origFpr = activeMock.db.identity!.fingerprint;
    const validWipeRaw = activeMock.db.settings.get(WIPE_VERIFIER_KEY)!;
    expect(inspectWipeVerifier(validWipeRaw).state).toBe("valid");

    // 1) Corrupt primary_pass_verifier_v1 on disk
    activeMock.db.settings.set(PRIMARY_PASSPHRASE_VERIFIER_KEY, "{corrupted-primary-json");
    act(() => ui.getStore().lock());

    // 1a) Wrong passphrase MUST NOT increment failed_unlock_count or wipe
    await expect(ui.getStore().unlock("WrongGuess#0")).rejects.toThrow(pgp.KeyringCorruptedError);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    // 1b) Entering backup wipe passphrase while primary verifier is corrupted MUST suspend wipe
    await expect(ui.getStore().unlock("BackupWipe#9")).rejects.toThrow(pgp.KeyringCorruptedError);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    // 1c) Entering real primary passphrase succeeds and self-heals primary_pass_verifier_v1
    await act(async () => {
      await ui.getStore().unlock("MainSecret#1");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(inspectWipeVerifier(activeMock.db.settings.get(PRIMARY_PASSPHRASE_VERIFIER_KEY)).state).toBe("valid");

    // 2) Corrupt ONLY wipe_pass_verifier_v1 while primary_pass_verifier_v1 is intact:
    //    2a) Wrong primary passphrases STILL increment failed_unlock_count (0 -> 1 -> 2) because
    //        primary proof unambiguously establishes mismatch (independent security policy).
    activeMock.db.settings.set(WIPE_VERIFIER_KEY, "{corrupted-wipe-json");
    act(() => ui.getStore().lock());
    await expect(ui.getStore().unlock("WrongGuess#A")).rejects.toThrow(pgp.PassphraseMismatchError);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("1");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    await expect(ui.getStore().unlock("WrongGuess#B")).rejects.toThrow(pgp.PassphraseMismatchError);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("2");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    //    2b) Entering the real primary passphrase unlocks cleanly, resets count, preserves identity,
    //        and surfaces a non-blocking reconfiguration warning toast.
    await act(async () => {
      await ui.getStore().unlock("MainSecret#1");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("0");
    expect(ui.getStore().toasts.some((t) => t.text.includes("备用抹除口令验证数据损坏"))).toBe(true);

    //    2c) Reaching threshold (3 wrong entries) with ONLY wipe_pass_verifier_v1 corrupted still
    //        enforces failed-unlock auto-wipe protection.
    act(() => ui.getStore().lock());
    await expect(ui.getStore().unlock("WrongGuess#1")).rejects.toThrow(pgp.PassphraseMismatchError);
    await expect(ui.getStore().unlock("WrongGuess#2")).rejects.toThrow(pgp.PassphraseMismatchError);
    await act(async () => {
      await ui.getStore().unlock("WrongGuess#3");
    });
    expect(activeMock.db.identity?.fingerprint).not.toBe(origFpr);
  });

  it("propagates native IPC indeterminate/corrupted outcomes and enforces independent backup policy", async () => {
    const ui = await mountStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Bob",
        email: "bob@test",
        passphrase: "MainSecret#2",
        curve: "curve25519",
        wipePassphrase: "BackupWipe#8",
        failedWipeLimit: 3,
      });
    });
    const origFpr = activeMock.db.identity!.fingerprint;
    const validWipe = await createWipeVerifier("BackupWipe#8", 12_000);
    const validPrimary = await createPrimaryPassphraseVerifier("MainSecret#2", 12_000);
    activeMock.db.settings.set(WIPE_VERIFIER_KEY, validWipe);
    activeMock.db.settings.set(PRIMARY_PASSPHRASE_VERIFIER_KEY, validPrimary);
    activeMock.db.settings.set(FAILED_WIPE_LIMIT_KEY, "3");
    act(() => ui.getStore().lock());

    // Activate native Tauri bridge indicator (`__TAURI_INTERNALS__.invoke`)
    const mockNativeInvoke = vi.fn();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = { invoke: mockNativeInvoke };

    // A) Native reports corrupted primary verifier -> wrong passphrase suspends counter & wipe
    nativeCoreInterceptor = (cmd) => {
      if (cmd === "core_verify_wipe_passphrase") return Promise.resolve({ status: "mismatch" });
      if (cmd === "core_verify_primary_passphrase") {
        return Promise.resolve({ status: "corrupted", reason: "native parser rejected record" });
      }
      return undefined;
    };
    await expect(ui.getStore().unlock("WrongGuess#1")).rejects.toThrow(pgp.KeyringCorruptedError);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    // B) Native IPC rejects unexpectedly -> error propagates with zero counter increment and zero wipe
    nativeCoreInterceptor = (cmd) => {
      if (cmd === "core_verify_wipe_passphrase") return Promise.resolve({ status: "mismatch" });
      if (cmd === "core_verify_primary_passphrase") return Promise.reject(new Error("native IPC fault"));
      return undefined;
    };
    await expect(ui.getStore().unlock("WrongGuess#2")).rejects.toThrow("native IPC fault");
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0").toBe("0");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    // C) Native reports ONLY wipe verifier corrupted while primary verifier proves mismatch ->
    //    independent policy continues failed-unlock threshold counting (0 -> 1)
    nativeCoreInterceptor = (cmd) => {
      if (cmd === "core_verify_wipe_passphrase") {
        return Promise.resolve({ status: "corrupted", reason: "native wipe record corrupted" });
      }
      if (cmd === "core_verify_primary_passphrase") return Promise.resolve({ status: "mismatch" });
      return undefined;
    };
    await expect(ui.getStore().unlock("WrongGuess#3")).rejects.toThrow(pgp.PassphraseMismatchError);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("1");
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);

    // D) Native reports corrupted wipe verifier -> real primary passphrase unlocks cleanly without wiping
    nativeCoreInterceptor = (cmd) => {
      if (cmd === "core_verify_wipe_passphrase") {
        return Promise.resolve({ status: "corrupted", reason: "native wipe record corrupted" });
      }
      if (cmd === "core_verify_primary_passphrase") return Promise.resolve({ status: "match" });
      return undefined;
    };
    await act(async () => {
      await ui.getStore().unlock("MainSecret#2");
    });
    expect(ui.getStore().unlocked).toBe(true);
    expect(activeMock.db.identity?.fingerprint).toBe(origFpr);
    expect(activeMock.db.settings.get(FAILED_UNLOCK_COUNT_KEY)).toBe("0");
    expect(ui.getStore().toasts.some((t) => t.text.includes("备用抹除口令验证数据损坏"))).toBe(true);
  });

  it("NEW-P2-01: cancels late primary verifier repair write when lock() fires during pending KDF or fallback", async () => {
    const ui = await mountStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Carol",
        email: "carol@test",
        passphrase: "MainSecret#3",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });

    // Precompute a valid v2 Argon2id replacement verifier JSON that the deferred native KDF will resolve with
    const replacementPrimary = await createPrimaryPassphraseVerifier("MainSecret#3");
    expect(inspectWipeVerifier(replacementPrimary).state).toBe("valid");

    // Corrupt primary_pass_verifier_v1 on disk and lock
    activeMock.db.settings.set(PRIMARY_PASSPHRASE_VERIFIER_KEY, "{corrupted-primary-json");
    act(() => ui.getStore().lock());
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);

    // Activate native Tauri bridge so createPrimaryPassphraseVerifier calls core_create_primary_passphrase_verifier
    const mockNativeInvoke = vi.fn();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = { invoke: mockNativeInvoke };

    let resolvePendingKdf!: (val: string) => void;
    let notifyKdfStarted!: () => void;
    const kdfStarted = new Promise<void>((resolve) => {
      notifyKdfStarted = resolve;
    });
    let guardedBatchCalls = 0;
    let primarySettingsSetCalls = 0;

    nativeCoreInterceptor = (cmd, args) => {
      if (cmd === "core_create_primary_passphrase_verifier") {
        notifyKdfStarted();
        return new Promise<string>((resolve) => {
          resolvePendingKdf = resolve;
        });
      }
      if (cmd === "settings_batch_set_guarded") {
        guardedBatchCalls += 1;
        return undefined;
      }
      if (cmd === "settings_set" && args?.key === PRIMARY_PASSPHRASE_VERIFIER_KEY) {
        primarySettingsSetCalls += 1;
        return undefined;
      }
      return undefined;
    };

    // Start valid unlock; it will decrypt PGP/PQ and pause inside createPrimaryPassphraseVerifier
    const unlockPromise = ui.getStore().unlock("MainSecret#3");
    await kdfStarted;

    // Fire lock() while KDF is still pending!
    act(() => ui.getStore().lock());

    // Now let the pending KDF resolve
    resolvePendingKdf(replacementPrimary);

    // Unlock must abort due to lock cancellation, with ZERO repair writes dispatched
    await expect(unlockPromise).rejects.toThrow("解锁过程中会话已被锁定");
    expect(guardedBatchCalls).toBe(0);
    expect(primarySettingsSetCalls).toBe(0);
    expect(activeMock.db.settings.get(PRIMARY_PASSPHRASE_VERIFIER_KEY)).toBe("{corrupted-primary-json");
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);

    // Scenario 2: Also verify the compatibility fallback path (when settings_batch_set_guarded returns
    // "unknown command" and lock() fires before the fallback settings_set loop executes).
    let rejectBatchAsUnknown!: (err: Error) => void;
    let notifyBatchStarted!: () => void;
    const batchStarted = new Promise<void>((resolve) => {
      notifyBatchStarted = resolve;
    });

    nativeCoreInterceptor = (cmd, args) => {
      if (cmd === "core_create_primary_passphrase_verifier") {
        return Promise.resolve(replacementPrimary);
      }
      if (cmd === "settings_batch_set_guarded") {
        notifyBatchStarted();
        return new Promise((_, reject) => {
          rejectBatchAsUnknown = reject;
        });
      }
      if (cmd === "settings_set" && args?.key === PRIMARY_PASSPHRASE_VERIFIER_KEY) {
        primarySettingsSetCalls += 1;
        return undefined;
      }
      return undefined;
    };

    const unlockPromise2 = ui.getStore().unlock("MainSecret#3");
    await batchStarted;
    act(() => ui.getStore().lock());
    rejectBatchAsUnknown(new Error("unknown command: settings_batch_set_guarded"));

    await expect(unlockPromise2).rejects.toThrow("解锁过程中会话已被锁定");
    expect(primarySettingsSetCalls).toBe(0);
    expect(activeMock.db.settings.get(PRIMARY_PASSPHRASE_VERIFIER_KEY)).toBe("{corrupted-primary-json");
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
  });

  it("R3-P2-01: cancels post-lock roomEndpoints and message body migration writes inside prepareUnlockedWorkspace", async () => {
    const ui = await mountStore();
    await act(async () => {
      await ui.getStore().createIdentity({
        name: "Dave",
        email: "dave@test",
        passphrase: "MainSecret#4",
        curve: "curve25519",
        failedWipeLimit: 3,
      });
    });

    // (a) Legacy plaintext roomEndpoints = "[]" while pausing partial_list inside prepareUnlockedWorkspace
    activeMock.db.settings.set("roomEndpoints", "[]");
    act(() => ui.getStore().lock());
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);

    let resolvePartialList!: (val: unknown[]) => void;
    let notifyPartialStarted!: () => void;
    const partialStarted = new Promise<void>((resolve) => {
      notifyPartialStarted = resolve;
    });
    let roomEndpointsWriteCalls = 0;

    nativeCoreInterceptor = (cmd, args) => {
      if (cmd === "partial_list") {
        notifyPartialStarted();
        return new Promise<unknown[]>((resolve) => {
          resolvePartialList = resolve;
        });
      }
      if (cmd === "settings_set" && args?.key === "roomEndpoints") {
        roomEndpointsWriteCalls += 1;
        return undefined;
      }
      return undefined;
    };

    const unlockA = ui.getStore().unlock("MainSecret#4");
    await partialStarted;
    act(() => ui.getStore().lock());
    resolvePartialList([]);

    await expect(unlockA).rejects.toThrow("解锁过程中会话已被锁定");
    expect(roomEndpointsWriteCalls).toBe(0);
    expect(activeMock.db.settings.get("roomEndpoints")).toBe("[]");
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);

    // (b) Plaintext outgoing attachment message marked "sending" while pausing message_set_status
    nativeCoreInterceptor = null;
    const plainAttBody = encodeAttachmentMessage({
      fileId: "0123456789abcdef0123456789abcdef",
      storageId: "0123456789abcdef0123456789abcdef",
      name: "report.pdf",
      mime: "application/pdf",
      size: 128,
      sha256: "a".repeat(64),
      totalChunks: 1,
    });
    activeMock.db.contacts.push({
      id: 1,
      name: "Peer",
      publicKey: null,
      fingerprint: null,
      verified: false,
      createdAt: Date.now(),
    });
    activeMock.db.messages.push({
      id: 42,
      contactId: 1,
      groupId: null,
      direction: "out",
      body: plainAttBody,
      msgId: "ATT00001",
      blocks: [],
      signatureOk: true,
      status: "sending",
      senderFpr: activeMock.db.identity!.fingerprint,
      createdAt: Date.now(),
    });

    let resolveStatusUpdate!: () => void;
    let notifyStatusStarted!: () => void;
    const statusStarted = new Promise<void>((resolve) => {
      notifyStatusStarted = resolve;
    });
    let messageUpdateBodyCalls = 0;

    nativeCoreInterceptor = (cmd) => {
      if (cmd === "message_set_status") {
        notifyStatusStarted();
        return new Promise<void>((resolve) => {
          resolveStatusUpdate = resolve;
        });
      }
      if (cmd === "message_update_body") {
        messageUpdateBodyCalls += 1;
        return undefined;
      }
      return undefined;
    };

    const unlockB = ui.getStore().unlock("MainSecret#4");
    await statusStarted;
    act(() => ui.getStore().lock());
    resolveStatusUpdate();

    await expect(unlockB).rejects.toThrow("解锁过程中会话已被锁定");
    expect(messageUpdateBodyCalls).toBe(0);
    expect(activeMock.db.messages.find((m) => m.id === 42)?.body).toBe(plainAttBody);
    expect(ui.getStore().unlocked).toBe(false);
    expect(pgp.isUnlocked()).toBe(false);
  });
});
