import { afterEach, describe, expect, it, vi } from "vitest";
import { isActiveWriteSession } from "../lib/sessionFence";
import {
  buildWorkspaceSyncEvent,
  createIdentitySessionController,
  isMockUnsupportedGateError,
  isValidWorkspaceSyncEvent,
  isWorkspaceEpochMismatchError,
  parseIdentityGateStatus,
  validateIdentityPassphrasePolicy,
} from "../lib/identitySession";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("identitySession — 纯校验与事件工具", () => {
  it("detects workspace epoch mismatch errors across Rust, WebDB, and mock formats", () => {
    const custom = new Error("mismatch");
    custom.name = "WorkspaceEpochMismatchError";
    expect(isWorkspaceEpochMismatchError(custom)).toBe(true);
    expect(isWorkspaceEpochMismatchError(new Error("WORKSPACE_EPOCH_MISMATCH"))).toBe(true);
    expect(isWorkspaceEpochMismatchError(new Error("工作区代次已变更"))).toBe(true);
    expect(isWorkspaceEpochMismatchError(new Error("身份状态已在其他会话中发生变更"))).toBe(true);
    expect(isWorkspaceEpochMismatchError(new Error("stale workspace_epoch"))).toBe(true);
    expect(isWorkspaceEpochMismatchError(new Error("network timeout"))).toBe(false);
  });

  it("allows gate fallback only in non-Tauri non-IndexedDB test mocks", () => {
    vi.stubGlobal("window", {});
    vi.stubGlobal("indexedDB", undefined);
    expect(isMockUnsupportedGateError(new Error("unknown command"))).toBe(true);
    expect(isMockUnsupportedGateError(new Error("未实现"))).toBe(true);
    expect(isMockUnsupportedGateError(new Error("disk corrupt"))).toBe(false);

    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    expect(isMockUnsupportedGateError(new Error("unknown command"))).toBe(false);

    vi.stubGlobal("window", {});
    vi.stubGlobal("indexedDB", {});
    expect(isMockUnsupportedGateError(new Error("unknown command"))).toBe(false);
  });

  it("parses gate status and validates passphrase policy and workspace sync events", () => {
    expect(parseIdentityGateStatus({ exists: true, hasPassphrase: 1 as unknown as boolean, workspaceEpoch: "e1" })).toEqual({
      exists: true,
      hasPassphrase: true,
      workspaceEpoch: "e1",
    });
    expect(parseIdentityGateStatus({ hasPassphrase: true })).toBeNull();

    expect(() => validateIdentityPassphrasePolicy("")).not.toThrow();
    expect(() => validateIdentityPassphrasePolicy("12345")).toThrow("至少需要 6 位");
    expect(() => validateIdentityPassphrasePolicy("", "abcdef")).toThrow("请先设置访问口令");
    expect(() => validateIdentityPassphrasePolicy("abcdef", "abcdef")).toThrow("不能与访问口令相同");
    expect(() => validateIdentityPassphrasePolicy("abcdef", "12345")).toThrow("至少需要 6 位");
    expect(() => validateIdentityPassphrasePolicy("abcdef", "ghijkl")).not.toThrow();

    const ev = buildWorkspaceSyncEvent("lock", "ep-1", "default", "tab-1", 100);
    expect(isValidWorkspaceSyncEvent(ev)).toBe(true);
    expect(isValidWorkspaceSyncEvent({ ...ev, kind: "invalid" })).toBe(false);
    expect(isValidWorkspaceSyncEvent({ ...ev, at: Number.NaN })).toBe(false);
  });
});

describe("identitySession — 会话控制器、锁隔离与代次重试", () => {
  it("isolates write tokens, serializes identity mutex across failures, and keeps instances independent", async () => {
    const a = createIdentitySessionController();
    const b = createIdentitySessionController();

    const tok1 = a.activateWriteSession();
    expect(isActiveWriteSession(tok1)).toBe(true);
    const tok2 = a.activateWriteSession();
    expect(isActiveWriteSession(tok1)).toBe(false);
    expect(isActiveWriteSession(tok2)).toBe(true);
    expect(b.getWriteToken()).toBeNull();
    a.revokeWriteSession();
    expect(isActiveWriteSession(tok2)).toBe(false);
    expect(a.getWriteToken()).toBeNull();

    const order: string[] = [];
    const p1 = a.withIdentityLock(async () => {
      order.push("1-start");
      await new Promise((r) => setTimeout(r, 10));
      order.push("1-end");
      throw new Error("expected fail");
    });
    const p2 = a.withIdentityLock(async () => {
      order.push("2");
      return "ok";
    });
    await expect(p1).rejects.toThrow("expected fail");
    expect(await p2).toBe("ok");
    expect(order).toEqual(["1-start", "1-end", "2"]);
  });

  it("retries once only on same-session epoch mismatch and rechecks beforeAttempt", async () => {
    const ctrl = createIdentitySessionController();
    ctrl.bumpEpoch();
    ctrl.setWorkspaceEpoch("ep1");
    ctrl.setUnlocked(true);
    const tok = ctrl.activateWriteSession();
    const startEpoch = ctrl.getEpoch();

    // Same-session epoch bump retries with latest epoch
    const seen: Array<string | undefined> = [];
    let checks = 0;
    const res = await ctrl.withSameSessionEpochRetry(
      startEpoch,
      tok,
      "ep1",
      async (ep) => {
        seen.push(ep);
        if (seen.length === 1) {
          ctrl.setWorkspaceEpoch("ep2");
          throw new Error("WORKSPACE_EPOCH_MISMATCH");
        }
        return "done";
      },
      () => {
        checks += 1;
        return true;
      },
    );
    expect(res).toBe("done");
    expect(seen).toEqual(["ep1", "ep2"]);
    expect(checks).toBe(2);

    // beforeAttempt returning false on retry aborts destructive replay
    let attemptChecks = 0;
    ctrl.setWorkspaceEpoch("ep3");
    await expect(
      ctrl.withSameSessionEpochRetry(
        startEpoch,
        tok,
        "ep3",
        async () => {
          ctrl.setWorkspaceEpoch("ep4");
          throw new Error("WORKSPACE_EPOCH_MISMATCH");
        },
        () => {
          attemptChecks += 1;
          return attemptChecks === 1;
        },
      ),
    ).rejects.toThrow("代次重试前已变更");

    // Cross-session switch prevents retry
    ctrl.setWorkspaceEpoch("ep5");
    let calls = 0;
    await expect(
      ctrl.withSameSessionEpochRetry(startEpoch, tok, "ep5", async () => {
        calls += 1;
        ctrl.bumpEpoch();
        ctrl.setWorkspaceEpoch("ep6");
        throw new Error("WORKSPACE_EPOCH_MISMATCH");
      }),
    ).rejects.toThrow("WORKSPACE_EPOCH_MISMATCH");
    expect(calls).toBe(1);
    ctrl.revokeWriteSession();
  });

  it("enforces atomic multi-key settings writes and safe gate fallback", async () => {
    const ctrl = createIdentitySessionController();
    const batchSpy = vi.fn(async () => undefined);
    const setSpy = vi.fn(async () => undefined);
    const io = { settingsBatchSetGuarded: batchSpy, settingsSet: setSpy };

    await expect(
      ctrl.commitSettingsEntriesAtomic(
        [
          { key: "a", value: "1" },
          { key: "b", value: "2" },
        ],
        () => true,
        io,
      ),
    ).rejects.toThrow("非原子多键写入");

    expect(await ctrl.commitSettingsEntriesAtomic([{ key: "a", value: "1" }], () => true, io)).toBe(true);
    expect(setSpy).toHaveBeenCalledTimes(1);

    ctrl.setWorkspaceEpoch("ep-ready");
    expect(
      await ctrl.commitSettingsEntriesAtomic(
        [
          { key: "a", value: "1" },
          { key: "b", value: "2" },
        ],
        () => true,
        io,
      ),
    ).toBe(true);
    expect(batchSpy).toHaveBeenCalledWith(
      [
        { key: "a", value: "1" },
        { key: "b", value: "2" },
      ],
      "ep-ready",
      false,
    );

    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    await expect(
      ctrl.fetchGateStatus({
        identityGateStatus: async () => {
          throw new Error("unknown command");
        },
        identityGet: async () => ({ hasPassphrase: false }),
        settingsGet: async () => null,
      }),
    ).rejects.toThrow("unknown command");

    vi.stubGlobal("window", {});
    vi.stubGlobal("indexedDB", undefined);
    const fallbackGate = await ctrl.fetchGateStatus({
      identityGateStatus: async () => {
        throw new Error("unknown command");
      },
      identityGet: async () => ({ hasPassphrase: true }),
      settingsGet: async () => "ep-fallback",
    });
    expect(fallbackGate).toEqual({ exists: true, hasPassphrase: true, workspaceEpoch: "ep-fallback" });
  });
});
