// 身份会话状态、活跃写令牌栅栏、工作区代次重试、跨标签页同步与门禁状态纯工具/控制器
// - 每个 StoreProvider 独立创建实例，无模块级可变共享状态
// - 不改变既有安全边界、锁顺序或错误识别口径
import { beginActiveWriteSession, endActiveWriteSession } from "./sessionFence";
import type { IdentityGateStatus } from "./types";

export interface IdentitySessionGuard {
  startEpoch: number;
  wsEpoch: string;
  writeToken: number | null;
}

export interface SessionWriteGuardCheck {
  startEpoch: number;
  writeToken: number | null;
  assertActive?: () => void;
}

export interface IdentitySessionStateAdapter {
  getEpoch: () => number;
  setEpoch: (next: number) => void;
  getWorkspaceEpoch: () => string;
  setWorkspaceEpoch: (next: string) => void;
  isUnlocked: () => boolean;
  setUnlocked: (next: boolean) => void;
  getWriteToken: () => number | null;
  setWriteToken: (next: number | null) => void;
}

export interface WorkspaceSyncEvent {
  kind: "wipe" | "lock" | "identity-changed";
  epoch: string;
  profileId: string;
  sender: string;
  at: number;
}

export interface AtomicSettingsIo {
  settingsBatchSetGuarded: (
    entries: Array<{ key: string; value: string }>,
    wsEpoch: string,
    allowWhenLocked: boolean,
  ) => Promise<unknown>;
  settingsSet: (key: string, value: string, wsEpoch?: string, writeToken?: number) => Promise<unknown>;
}

export interface GateStatusIo {
  identityGateStatus: () => Promise<Partial<IdentityGateStatus> | null | undefined>;
  identityGet: () => Promise<{ hasPassphrase?: boolean } | null | undefined>;
  settingsGet: (key: string) => Promise<string | null>;
}

/** Round-21 Important: 统一识别全部后端（Rust db.rs / WebDB / mock.ts / mockTauriDb.ts）的工作区代次冲突错误 */
export function isWorkspaceEpochMismatchError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    (err instanceof Error && err.name === "WorkspaceEpochMismatchError") ||
    /WORKSPACE_EPOCH_MISMATCH|工作区代次已变[化更]|身份状态已在其他会话中发生变更|workspace[_\s-]*epoch/i.test(msg)
  );
}

/** 仅兼容精简 Vitest 测试替身未实现 identity_gate_status 的情况；真实 Tauri / IndexedDB 必须向上抛错（P0-04） */
export function isMockUnsupportedGateError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    typeof window !== "undefined" &&
    !("__TAURI_INTERNALS__" in window) &&
    typeof indexedDB === "undefined" &&
    /unknown|unsupported|未实现|未知/i.test(msg)
  );
}

export function parseIdentityGateStatus(st: Partial<IdentityGateStatus> | null | undefined): IdentityGateStatus | null {
  if (st && typeof st.exists === "boolean") {
    return {
      exists: st.exists,
      hasPassphrase: Boolean(st.hasPassphrase),
      workspaceEpoch: st.workspaceEpoch ?? "",
    };
  }
  return null;
}

/** P1-03: 新建/设置主口令与备用抹除口令统一校验策略 */
export function validateIdentityPassphrasePolicy(passphrase: string, wipePassphrase?: string): void {
  if (passphrase && passphrase.length < 6) {
    throw new Error("访问口令至少需要 6 位字符");
  }
  if (wipePassphrase && wipePassphrase.trim()) {
    if (!passphrase) {
      throw new Error("请先设置访问口令，再配置备用抹除口令");
    }
    if (wipePassphrase === passphrase) {
      throw new Error("备用抹除口令不能与访问口令相同");
    }
    if (wipePassphrase.length < 6) {
      throw new Error("备用抹除口令至少需要 6 位字符");
    }
  }
}

export function buildWorkspaceSyncEvent(
  kind: WorkspaceSyncEvent["kind"],
  epoch: string,
  profileId: string,
  sender: string,
  at = Date.now(),
): WorkspaceSyncEvent {
  return { kind, epoch, profileId, sender, at };
}

export function isValidWorkspaceSyncEvent(raw: unknown): raw is WorkspaceSyncEvent {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const ev = raw as Record<string, unknown>;
  return (
    (ev.kind === "wipe" || ev.kind === "lock" || ev.kind === "identity-changed") &&
    typeof ev.epoch === "string" &&
    typeof ev.profileId === "string" &&
    typeof ev.sender === "string" &&
    typeof ev.at === "number" &&
    Number.isFinite(ev.at)
  );
}

export interface IdentitySessionController {
  getEpoch: () => number;
  bumpEpoch: () => number;
  getWorkspaceEpoch: () => string;
  setWorkspaceEpoch: (next: string) => void;
  isUnlocked: () => boolean;
  setUnlocked: (next: boolean) => void;
  getWriteToken: () => number | null;
  activateWriteSession: () => number;
  revokeWriteSession: () => void;
  snapshotGuard: () => IdentitySessionGuard;
  isSameSession: (startEpoch: number, writeToken: number | null) => boolean;
  isWriteGuardActive: (guard: SessionWriteGuardCheck, isIdentityReady: () => boolean) => boolean;
  resolveSameSessionWsEpoch: (startEpoch: number, writeToken: number | null, fallbackWsEpoch: string) => string;
  beginMaintenanceCommit: () => () => void;
  withSameSessionEpochRetry: <T>(
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
    fn: (wsEpoch?: string) => Promise<T>,
    beforeAttempt?: () => boolean | Promise<boolean>,
  ) => Promise<T>;
  withIdentityLock: <T>(fn: () => Promise<T>) => Promise<T>;
  commitSettingsEntriesAtomic: (
    entries: Array<{ key: string; value: string }>,
    isAlive: () => boolean,
    io: AtomicSettingsIo,
  ) => Promise<boolean>;
  fetchGateStatus: (io: GateStatusIo) => Promise<IdentityGateStatus>;
  broadcastWorkspaceEvent: (
    kind: WorkspaceSyncEvent["kind"],
    epoch: string,
    meta: { channelName: string; storageKey: string; profileId: string; sender: string },
  ) => void;
}

export function createIdentitySessionController(adapter?: IdentitySessionStateAdapter): IdentitySessionController {
  let ownedEpoch = 0;
  let ownedWorkspaceEpoch = "";
  let ownedUnlocked = false;
  let ownedWriteToken: number | null = null;
  let identityMutex: Promise<unknown> = Promise.resolve();
  // 轮换和清理已由身份锁串行化。只等待落盘到内存更新这段，不在持有文件槽锁时等待整个身份锁。
  let maintenanceCommit: Promise<void> | null = null;
  const beginMaintenanceCommit = () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    maintenanceCommit = pending;
    return () => {
      if (maintenanceCommit === pending) maintenanceCommit = null;
      finish();
    };
  };

  const state: IdentitySessionStateAdapter = adapter ?? {
    getEpoch: () => ownedEpoch,
    setEpoch: (next) => {
      ownedEpoch = next;
    },
    getWorkspaceEpoch: () => ownedWorkspaceEpoch,
    setWorkspaceEpoch: (next) => {
      ownedWorkspaceEpoch = next;
    },
    isUnlocked: () => ownedUnlocked,
    setUnlocked: (next) => {
      ownedUnlocked = next;
    },
    getWriteToken: () => ownedWriteToken,
    setWriteToken: (next) => {
      ownedWriteToken = next;
    },
  };

  const activateWriteSession = (): number => {
    endActiveWriteSession(state.getWriteToken());
    const token = beginActiveWriteSession();
    state.setWriteToken(token);
    return token;
  };

  const revokeWriteSession = (): void => {
    endActiveWriteSession(state.getWriteToken());
    state.setWriteToken(null);
  };

  const isSameSession = (startEpoch: number, writeToken: number | null): boolean =>
    state.getEpoch() === startEpoch && state.getWriteToken() === writeToken && state.isUnlocked();

  /** 仅在同一解锁会话与同一活跃写令牌内跟随本标签页合法推进的 workspaceEpoch，跨标签页身份变更仍由旧 epoch 与写令牌严格拦截（I-4） */
  const resolveSameSessionWsEpoch = (
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
  ): string => {
    if (isSameSession(startEpoch, writeToken)) {
      return state.getWorkspaceEpoch() || fallbackWsEpoch;
    }
    return fallbackWsEpoch;
  };

  const withSameSessionEpochRetry = async <T,>(
    startEpoch: number,
    writeToken: number | null,
    fallbackWsEpoch: string,
    fn: (wsEpoch?: string) => Promise<T>,
    beforeAttempt?: () => boolean | Promise<boolean>,
  ): Promise<T> => {
    if (beforeAttempt && !(await beforeAttempt())) {
      throw new Error("会话或前置条件已变更，已中止写入");
    }
    const firstEpoch = resolveSameSessionWsEpoch(startEpoch, writeToken, fallbackWsEpoch);
    try {
      return await fn(firstEpoch || undefined);
    } catch (err) {
      if (!isWorkspaceEpochMismatchError(err) || !isSameSession(startEpoch, writeToken)) throw err;
      if (maintenanceCommit && resolveSameSessionWsEpoch(startEpoch, writeToken, fallbackWsEpoch) === firstEpoch) {
        await maintenanceCommit;
      }
      const latestEpoch = resolveSameSessionWsEpoch(startEpoch, writeToken, fallbackWsEpoch);
      if (
        isSameSession(startEpoch, writeToken) &&
        latestEpoch &&
        latestEpoch !== firstEpoch
      ) {
        // Round-23 Important (I2): 内部代次重试前必须逐次复核调用方前置守卫（槽归属/磁盘未终验/未受阻），绝不盲目重试破坏性删除！
        if (beforeAttempt && !(await beforeAttempt())) {
          throw new Error("会话或前置条件在代次重试前已变更，已中止写入");
        }
        return await fn(latestEpoch);
      }
      throw err;
    }
  };

  /** 串行化全部身份/口令/抹除/轮换操作，彻底消除并发交错竞态（P0-02, P0-03） */
  const withIdentityLock = <T,>(fn: () => Promise<T>): Promise<T> => {
    const run = identityMutex.then(fn, fn);
    identityMutex = run.catch(() => {});
    return run;
  };

  const isWriteGuardActive = (guard: SessionWriteGuardCheck, isIdentityReady: () => boolean): boolean => {
    if (guard.assertActive) {
      try {
        guard.assertActive();
        return true;
      } catch {
        return false;
      }
    }
    return isSameSession(guard.startEpoch, guard.writeToken) && isIdentityReady();
  };

  const commitSettingsEntriesAtomic = async (
    entries: Array<{ key: string; value: string }>,
    isAlive: () => boolean,
    io: AtomicSettingsIo,
  ): Promise<boolean> => {
    if (!isAlive()) return false;
    const wsEpoch = state.getWorkspaceEpoch();
    if (wsEpoch) {
      await io.settingsBatchSetGuarded(entries, wsEpoch, false);
    } else if (entries.length === 1) {
      await io.settingsSet(entries[0].key, entries[0].value, undefined, state.getWriteToken() ?? undefined);
    } else {
      throw new Error("工作区代次未就绪，已拒绝非原子多键写入");
    }
    return isAlive();
  };

  /** 仅读取身份是否存在与门禁状态，绝不在锁屏前读取姓名/邮箱/指纹/私钥（P1-01） */
  const fetchGateStatus = async (io: GateStatusIo): Promise<IdentityGateStatus> => {
    try {
      const parsed = parseIdentityGateStatus(await io.identityGateStatus());
      if (parsed) return parsed;
    } catch (err) {
      if (!isMockUnsupportedGateError(err)) throw err;
    }
    const id = await io.identityGet();
    return {
      exists: Boolean(id),
      hasPassphrase: Boolean(id?.hasPassphrase),
      workspaceEpoch: (await io.settingsGet("workspace_epoch_v1").catch(() => null)) ?? "",
    };
  };

  /** 跨标签页广播身份变更、锁定与清理事件（按 activeProfileId 隔离，P0-08） */
  const broadcastWorkspaceEvent = (
    kind: WorkspaceSyncEvent["kind"],
    epoch: string,
    meta: { channelName: string; storageKey: string; profileId: string; sender: string },
  ): void => {
    const payload = buildWorkspaceSyncEvent(kind, epoch, meta.profileId, meta.sender);
    try {
      if (typeof BroadcastChannel !== "undefined") {
        const ch = new BroadcastChannel(meta.channelName);
        ch.postMessage(payload);
        ch.close();
      }
    } catch {
      // 忽略无 BroadcastChannel 环境
    }
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(meta.storageKey, JSON.stringify(payload));
      }
    } catch {
      // 忽略无 localStorage 环境
    }
  };

  return {
    getEpoch: () => state.getEpoch(),
    bumpEpoch: () => {
      const next = state.getEpoch() + 1;
      state.setEpoch(next);
      return next;
    },
    getWorkspaceEpoch: () => state.getWorkspaceEpoch(),
    setWorkspaceEpoch: (next) => state.setWorkspaceEpoch(next),
    isUnlocked: () => state.isUnlocked(),
    setUnlocked: (next) => state.setUnlocked(next),
    getWriteToken: () => state.getWriteToken(),
    activateWriteSession,
    revokeWriteSession,
    snapshotGuard: () => ({
      startEpoch: state.getEpoch(),
      wsEpoch: state.getWorkspaceEpoch(),
      writeToken: state.getWriteToken(),
    }),
    isSameSession,
    isWriteGuardActive,
    resolveSameSessionWsEpoch,
    beginMaintenanceCommit,
    withSameSessionEpochRetry,
    withIdentityLock,
    commitSettingsEntriesAtomic,
    fetchGateStatus,
    broadcastWorkspaceEvent,
  };
}
