import PassphraseStrength from "./PassphraseStrength";
// 设置页：Apple HIG 5 分组架构（身份与备份 / 锁定与数据保护 / 设备与多端同步 / 高级密码学与传输 / 版本与危险操作）
import React, { useEffect, useId, useRef, useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups, type KeystoreBackendKind, type PushWebhookKind } from "../lib/types";
import {
  Avatar,
  BackButton,
  ConfirmDialog,
  CopyButton,
  Field,
  Icon,
  Spinner,
  Switch,
  inputCls,
  preferredScrollBehavior,
  primaryBtnCls,
  secondaryBtnCls,
} from "./common";
import { saveTextFile } from "../lib/platform";
import {
  captureActiveSessionGuard,
  exportIdentityPrivateKeyToPath,
  hasNativeCoreBridge,
  isUnlocked,
} from "../lib/pgp";
import { ALLOWED_FAILED_WIPE_LIMITS } from "../lib/wipeProtection";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";
import { APP_VERSION } from "../lib/updater";
import {
  clearMigrationHandoff,
  getMigrationHandoff,
  subscribeMigrationHandoff,
  type MigrationHandoff,
} from "../lib/migrationChecklist";
import { ExportScopeSummary, PostImportChecklistCard } from "./MigrationChecklistCard";
import TransferCenter from "./TransferCenter";
import UpdatePanel from "./UpdatePanel";

function describeKeystoreBackend(
  backend: KeystoreBackendKind | undefined,
  backupExcluded: boolean | undefined,
): { badge: string; tone: "ok" | "warn"; detail: string } {
  const backupPrefix = backupExcluded ? "已排除系统云备份 · " : "";
  switch (backend) {
    case "ios_keychain":
      return {
        badge: "系统密钥库",
        tone: "ok",
        detail: `${backupPrefix}iOS Keychain（仅解锁且仅限本机）`,
      };
    case "macos_keychain":
      return {
        badge: "系统密钥库",
        tone: "ok",
        detail: `${backupPrefix}macOS Keychain（仅解锁且仅限本机）`,
      };
    case "android_keystore_strongbox":
      return {
        badge: "StrongBox 硬件级",
        tone: "ok",
        detail: `${backupPrefix}Android StrongBox 硬件密钥库（AES-256-GCM）`,
      };
    case "android_keystore_tee":
      return {
        badge: "TEE 硬件级",
        tone: "ok",
        detail: `${backupPrefix}Android TEE 可信执行环境（AES-256-GCM）`,
      };
    case "windows_dpapi":
      return {
        badge: "系统密钥库",
        tone: "ok",
        detail: `${backupPrefix}Windows DPAPI（仅当前用户绑定）`,
      };
    case "linux_secret_service":
      return {
        badge: "系统密钥库",
        tone: "ok",
        detail: `${backupPrefix}Linux Secret Service（桌面密钥环）`,
      };
    case "file_fallback_0600":
      return {
        badge: "降级文件模式",
        tone: "warn",
        detail: `${backupPrefix}本机 0600 文件回退（系统密钥库不可用，建议设置强访问口令）`,
      };
    case "web_browser_none":
      return {
        badge: "无硬件密钥库",
        tone: "warn",
        detail: "浏览器无硬件密钥库（请务必使用强访问口令）",
      };
    default:
      return {
        badge: "检测中",
        tone: "warn",
        detail: "正在检测本机密钥保管库状态",
      };
  }
}

export type SettingsTab = "identity" | "security" | "devices" | "advanced" | "about";

const SETTINGS_TABS: Array<{ id: SettingsTab; label: string; icon: string }> = [
  { id: "identity", label: "身份与备份", icon: "user" },
  { id: "security", label: "锁定与数据保护", icon: "lock" },
  { id: "devices", label: "设备与多端同步", icon: "devices" },
  { id: "advanced", label: "高级密码学与传输", icon: "sliders" },
  { id: "about", label: "版本与危险操作", icon: "info" },
];

const LAST_TAB_KEY = "pigeon.settings.lastTab";

function loadSavedTab(): SettingsTab {
  try {
    const v = sessionStorage.getItem(LAST_TAB_KEY);
    if (v && SETTINGS_TABS.some((t) => t.id === v)) return v as SettingsTab;
  } catch {
    // 忽略无 sessionStorage 环境
  }
  return "identity";
}

function Section({ title, danger = false, children }: { title: string; danger?: boolean; children: React.ReactNode }) {
  return (
    <section className="settings-section" data-danger={danger ? "true" : undefined}>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export default function SettingsView({ initialTab }: { initialTab?: SettingsTab } = {}) {
  const {
    identity, settings, setSetting, changePass, wipeData, toast, lock, unlocked, hiddenPrefsCorrupted,
    pqFpr, pqAnchor, prekeyGen = 1, prekeyLastRotatedAt = 0, retiringPrekeyCount = 0, myOrg, rotateKeys, selfRevoke, revokeContact, createOrg, issueCertTo, contacts, exportFullBackup,
    wipeProtection, setWipePassphrase, clearWipePassphrase, setFailedWipeLimit,
    deviceId, deviceName, relayStatus, relayConnGen = 0, relayDeviceSyncEnabled, relayDeviceCount, relayDevices,
    relayStaleBundleInfo,
    refreshRelayDevices, renameRelayDevice, revokeRelayDevice, requestHistorySync, outgoingHistorySync = null,
    messages = {}, fileTransfers = {},
    pushWebhookUrl = "", pushWebhookKind = "bark", pushWakeupSupported = false, pushWakeupEnabledOnServer = false,
    savePushWebhook,
    profiles = [], activeProfileId = "default", securityPosture = null,
    refreshSecurityPosture,
    switchProfile, createProfile, renameProfileLabel, deleteProfile,
  } = useStore();
  const protection = wipeProtection ?? { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 };
  const safeDeviceName = deviceName ?? "";
  const safeRelayDevices = relayDevices ?? [];
  const tabId = useId();
  const tabBtnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const transferCenterRef = useRef<HTMLDivElement>(null);

  const [migrationHandoff, setMigrationHandoffState] = useState<MigrationHandoff | null>(() =>
    getMigrationHandoff(),
  );
  const [activeTab, setActiveTab] = useState<SettingsTab>(() =>
    initialTab ?? (getMigrationHandoff() ? "devices" : loadSavedTab()),
  );
  const [isCompactViewport, setIsCompactViewport] = useState<boolean>(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(max-width: 767.98px)").matches
      : false,
  );
  const [mobileInDetail, setMobileInDetail] = useState<boolean>(() =>
    Boolean(initialTab || getMigrationHandoff()),
  );

  useEffect(() => {
    setMigrationHandoffState(getMigrationHandoff());
    return subscribeMigrationHandoff(() => {
      setMigrationHandoffState(getMigrationHandoff());
    });
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia("(max-width: 767.98px)");
    const sync = () => setIsCompactViewport(mql.matches);
    sync();
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", sync);
      return () => mql.removeEventListener("change", sync);
    }
    mql.addListener?.(sync);
    return () => mql.removeListener?.(sync);
  }, []);

  useBackHandler(isCompactViewport && mobileInDetail, () => setMobileInDetail(false), {
    priority: BACK_PRIORITY.VIEW + 5,
  });
  const [oldPass, setOldPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newPass2, setNewPass2] = useState("");
  const [passError, setPassError] = useState("");
  const [changingPass, setChangingPass] = useState(false);
  const [confirmRemovePass, setConfirmRemovePass] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [wipeRiskAccepted, setWipeRiskAccepted] = useState(false);
  const [editingWipePass, setEditingWipePass] = useState(false);
  const [wipeMainPass, setWipeMainPass] = useState("");
  const [wipeNewPass, setWipeNewPass] = useState("");
  const [wipeNewPass2, setWipeNewPass2] = useState("");
  const [wipePassError, setWipePassError] = useState("");
  const [savingWipePass, setSavingWipePass] = useState(false);
  const [confirmClearWipePass, setConfirmClearWipePass] = useState(false);
  const [failLimitDraft, setFailLimitDraft] = useState(String(protection.failedWipeLimit));
  const [failLimitMainPass, setFailLimitMainPass] = useState("");
  const [failLimitError, setFailLimitError] = useState("");
  const [savingFailLimit, setSavingFailLimit] = useState(false);
  const [blockSizeDraft, setBlockSizeDraft] = useState(String(settings.blockSize));
  const [savingBlockSize, setSavingBlockSize] = useState(false);
  const [confirmRotatePrekey, setConfirmRotatePrekey] = useState(false);
  const [rotatingKeys, setRotatingKeys] = useState(false);
  const [deviceNameDraft, setDeviceNameDraft] = useState(safeDeviceName);
  const [savingDeviceName, setSavingDeviceName] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [revokeDeviceTarget, setRevokeDeviceTarget] = useState<{ deviceId: string; deviceName: string } | null>(null);
  const [orgName, setOrgName] = useState("");
  const [certTarget, setCertTarget] = useState("");
  const [certRole, setCertRole] = useState<"admin" | "member">("member");
  const [revokeTarget, setRevokeTarget] = useState("");
  const [revokeReason, setRevokeReason] = useState("");
  const [confirmRevokeContact, setConfirmRevokeContact] = useState(false);
  const [selfRevokeReason, setSelfRevokeReason] = useState("");
  const [selfRevoking, setSelfRevoking] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [backupPass, setBackupPass] = useState("");
  const [backupError, setBackupError] = useState("");
  const [editingProfileId, setEditingProfileId] = useState<string | null>(null);
  const [profileLabelDraft, setProfileLabelDraft] = useState("");
  const [savingProfileLabel, setSavingProfileLabel] = useState(false);
  const [creatingProfile, setCreatingProfile] = useState(false);
  const [deleteProfileTarget, setDeleteProfileTarget] = useState<{ id: string; label: string; isActive: boolean } | null>(null);
  const [pushUrlDraft, setPushUrlDraft] = useState(pushWebhookUrl);
  const [pushKindDraft, setPushKindDraft] = useState<PushWebhookKind>(pushWebhookKind);
  const [savingPushWebhook, setSavingPushWebhook] = useState(false);
  const [pushWebhookError, setPushWebhookError] = useState("");

  useEffect(() => {
    setPushUrlDraft(pushWebhookUrl);
  }, [pushWebhookUrl]);

  useEffect(() => {
    setPushKindDraft(pushWebhookKind);
  }, [pushWebhookKind]);

  useEffect(() => {
    const onTabEvent = (event: Event) => {
      const next = (event as CustomEvent<SettingsTab>).detail;
      if (next && SETTINGS_TABS.some((t) => t.id === next)) {
        setActiveTab(next);
        setMobileInDetail(true);
        try {
          sessionStorage.setItem(LAST_TAB_KEY, next);
        } catch {
          // 忽略
        }
      }
    };
    window.addEventListener("pigeon:settings-tab", onTabEvent);
    return () => window.removeEventListener("pigeon:settings-tab", onTabEvent);
  }, []);

  function selectTab(next: SettingsTab, focus = false) {
    setActiveTab(next);
    try {
      sessionStorage.setItem(LAST_TAB_KEY, next);
    } catch {
      // 忽略
    }
    if (focus) tabBtnRefs.current[next]?.focus();
  }

  function handleNavKeyDown(event: React.KeyboardEvent) {
    const idx = SETTINGS_TABS.findIndex((t) => t.id === activeTab);
    if (event.key === "ArrowDown" || event.key === "ArrowRight") {
      event.preventDefault();
      selectTab(SETTINGS_TABS[(idx + 1) % SETTINGS_TABS.length].id, true);
    } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
      event.preventDefault();
      selectTab(SETTINGS_TABS[(idx - 1 + SETTINGS_TABS.length) % SETTINGS_TABS.length].id, true);
    } else if (event.key === "Home") {
      event.preventDefault();
      selectTab(SETTINGS_TABS[0].id, true);
    } else if (event.key === "End") {
      event.preventDefault();
      selectTab(SETTINGS_TABS[SETTINGS_TABS.length - 1].id, true);
    }
  }

  useEffect(() => {
    if (activeTab === "identity") {
      void refreshSecurityPosture?.();
    }
  }, [activeTab, refreshSecurityPosture]);

  useEffect(() => {
    if (!unlocked) {
      clearMigrationHandoff();
      try {
        sessionStorage.removeItem(LAST_TAB_KEY);
      } catch {
        // 忽略
      }
    }
  }, [unlocked]);

  useEffect(() => {
    setDeviceNameDraft(safeDeviceName);
  }, [safeDeviceName]);

  useEffect(() => {
    if (relayStatus === "online" && relayDeviceSyncEnabled) {
      setLoadingDevices(true);
      void refreshRelayDevices()
        .catch(() => {})
        .finally(() => setLoadingDevices(false));
    }
  }, [relayStatus, relayDeviceSyncEnabled, relayDeviceCount, refreshRelayDevices]);

  useEffect(() => {
    setFailLimitDraft(String(protection.failedWipeLimit));
  }, [protection.failedWipeLimit]);

  if (!identity) return null;

  async function exportPublicKey() {
    try {
      const path = await saveTextFile(`${identity!.name}.公钥.asc`, identity!.publicKey);
      if (path) toast(`公钥已导出：${path}`, "success");
    } catch (e) {
      toast(`导出公钥失败：${e instanceof Error ? e.message : String(e)}`, "error");
    }
  }

  async function exportPrivateKey() {
    try {
      if (!unlocked || !isUnlocked()) {
        toast("导出私钥失败：请先解锁身份后再导出私钥", "error");
        return;
      }
      if (hasNativeCoreBridge()) {
        const sessionGuard = captureActiveSessionGuard();
        const { save } = await import("@tauri-apps/plugin-dialog");
        const path = await save({ defaultPath: `${identity!.name}.PGP私钥.asc` });
        if (!path) return;
        await exportIdentityPrivateKeyToPath(path, sessionGuard);
        toast("经典 PGP 私钥已导出（不含抗量子身份锚），请妥善保管", "success");
        return;
      }
      const path = await saveTextFile(`${identity!.name}.PGP私钥.asc`, identity!.privateKey);
      if (path) toast("经典 PGP 私钥已导出（不含抗量子身份锚），请妥善保管", "success");
    } catch (e) {
      toast(`导出私钥失败：${e instanceof Error ? e.message : String(e)}`, "error");
    }
  }

  async function submitFullBackup() {
    setBackupError("");
    try {
      const encryptedJson = await exportFullBackup(backupPass);
      const path = await saveTextFile(`${identity!.name}.完整加密备份.pigeon.json`, encryptedJson);
      if (path) {
        toast("完整加密身份备份已导出（含 PGP + 抗量子身份锚 + 证书链）", "success");
        setBackingUp(false);
        setBackupPass("");
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setBackupError(msg);
      toast(`导出完整备份失败：${msg}`, "error");
    }
  }

  async function submitChangePass() {
    setPassError("");
    if (newPass !== newPass2) return setPassError("两次输入的新口令不一致");
    if (!newPass) return setConfirmRemovePass(true);
    if (newPass.length < 6) return setPassError("新访问口令至少需要 6 位字符");
    setChangingPass(true);
    try {
      await changePass(oldPass, newPass);
      setOldPass("");
      setNewPass("");
      setNewPass2("");
    } catch (e) {
      setPassError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setChangingPass(false);
    }
  }

  async function submitWipePassphrase() {
    setWipePassError("");
    if (!wipeMainPass) return setWipePassError("请输入当前访问口令以确认身份");
    if (wipeNewPass.length < 6) return setWipePassError("备用抹除口令至少需要 6 位字符");
    if (wipeNewPass !== wipeNewPass2) return setWipePassError("两次输入的备用抹除口令不一致");
    if (wipeNewPass === wipeMainPass) return setWipePassError("备用抹除口令不能与访问口令相同");
    if (!wipeRiskAccepted) return setWipePassError("请确认已了解备用抹除口令的风险");
    setSavingWipePass(true);
    try {
      await setWipePassphrase(wipeMainPass, wipeNewPass);
      setEditingWipePass(false);
      setWipeMainPass("");
      setWipeNewPass("");
      setWipeNewPass2("");
    } catch (e) {
      setWipePassError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setSavingWipePass(false);
    }
  }

  async function submitFailedWipeLimit() {
    setFailLimitError("");
    const nextLimit = Number(failLimitDraft);
    if (!failLimitMainPass) return setFailLimitError("请输入当前访问口令以保存此项更改");
    setSavingFailLimit(true);
    try {
      await setFailedWipeLimit(failLimitMainPass, nextLimit);
      setFailLimitMainPass("");
    } catch (e) {
      setFailLimitError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setSavingFailLimit(false);
    }
  }

  const securityBusy = changingPass || savingWipePass || savingFailLimit;
  const removePass = identity.hasPassphrase && !newPass && !newPass2;
  const canChangePass = !securityBusy && (identity.hasPassphrase ? !!oldPass : !!newPass);
  const blockSize = Number(blockSizeDraft);
  const validSize = Number.isInteger(blockSize) && blockSize >= 64 && blockSize <= 8000;
  const failLimitOptions = ALLOWED_FAILED_WIPE_LIMITS.includes(protection.failedWipeLimit as (typeof ALLOWED_FAILED_WIPE_LIMITS)[number])
    ? [...ALLOWED_FAILED_WIPE_LIMITS]
    : [...ALLOWED_FAILED_WIPE_LIMITS, protection.failedWipeLimit].sort((a, b) => a - b);
  const revokeContactObj = contacts.find((c) => String(c.id) === revokeTarget);

  const currentTabMeta = SETTINGS_TABS.find((t) => t.id === activeTab) ?? SETTINGS_TABS[0];
  const showMobileList = isCompactViewport && !mobileInDetail;
  const inSettingsDetail = !showMobileList;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="page-heading">
        {isCompactViewport && mobileInDetail ? (
          <button
            type="button"
            className="icon-button"
            aria-label="返回设置分类"
            onClick={() => setMobileInDetail(false)}
          >
            <Icon name="arrowLeft" size={20} />
          </button>
        ) : (
          <BackButton always />
        )}
        <h1>{isCompactViewport && mobileInDetail ? currentTabMeta.label : "设置"}</h1>
      </header>
      <div className="settings-layout">
        {!isCompactViewport ? (
          <nav
            className="settings-nav"
            role="tablist"
            aria-label="设置分类"
            aria-orientation="vertical"
            onKeyDown={handleNavKeyDown}
          >
            {SETTINGS_TABS.map((t) => (
              <button
                key={t.id}
                ref={(el) => { tabBtnRefs.current[t.id] = el; }}
                type="button"
                role="tab"
                id={`${tabId}-tab-${t.id}`}
                aria-controls={`${tabId}-panel-${t.id}`}
                aria-selected={activeTab === t.id}
                tabIndex={activeTab === t.id ? 0 : -1}
                className="settings-nav-btn"
                onClick={() => selectTab(t.id)}
              >
                <Icon name={t.icon} size={16} />
                <span>{t.label}</span>
              </button>
            ))}
          </nav>
        ) : showMobileList ? (
          <nav className="settings-mobile-list" aria-label="设置分类">
            {SETTINGS_TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                className="settings-mobile-row"
                onClick={() => {
                  selectTab(t.id);
                  setMobileInDetail(true);
                }}
              >
                <Icon name={t.icon} size={18} className="text-muted" />
                <span className="min-w-0 flex-1">{t.label}</span>
                <Icon name="chevronDown" size={16} className="-rotate-90 text-muted" />
              </button>
            ))}
          </nav>
        ) : null}

        <div className="settings-scroll" hidden={showMobileList}>
          <div className="settings-content">
            {relayStaleBundleInfo && (
              <div
                className="mb-4 rounded-xl bg-peach px-4 py-3 text-[0.8125rem] leading-6 text-clay ring-1 ring-line"
                role="status"
                data-testid="stale-bundle-guidance"
              >
                检测到私人中继已保存更新代次的抗量子密钥束（中继代次 #{relayStaleBundleInfo.serverGen}，本机代次 #{relayStaleBundleInfo.localGen}）。本机已保留中继最新密钥束而不覆盖；请从已轮换密钥的设备导出最新完整加密身份备份并在本机重新导入，以免无法解密使用新封装钥发来的消息。
              </div>
            )}
            {/* 1. 身份与备份 */}
            <div
              role={isCompactViewport ? undefined : "tabpanel"}
              id={`${tabId}-panel-identity`}
              aria-labelledby={isCompactViewport ? undefined : `${tabId}-tab-identity`}
              hidden={activeTab !== "identity"}
            >
              <Section title="我的身份">
                <div className="flex flex-wrap items-center gap-4">
                  <Avatar name={identity.name} size={52} />
                  <div className="min-w-32 flex-1">
                    <div className="text-[1rem] font-semibold text-ink">{identity.name}</div>
                    <div className="text-[0.8125rem] text-muted">{identity.email || "未设置邮箱"}</div>
                  </div>
                  <div className="text-right text-[0.75rem] text-muted">
                    <div>{identity.curve === "p256" ? "NIST P-256" : "Ed25519 + X25519"}</div>
                    <div>{identity.hasPassphrase ? "私钥受口令保护" : "私钥未设口令"}</div>
                  </div>
                </div>
                <div className="mt-4">
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[0.8125rem] font-medium text-body">我的指纹</span>
                    <CopyButton text={identity.fingerprint} label="复制" />
                  </div>
                  <div className="rounded-xl bg-linen px-3.5 py-2.5 font-mono text-[0.8125rem] leading-6 tracking-wide text-body ring-1 ring-line">
                    {fingerprintGroups(identity.fingerprint)}
                  </div>
                </div>
                {!identity.hasPassphrase && (
                  <p className="mt-3 flex items-start gap-2 rounded-xl bg-peach px-3.5 py-2.5 text-[0.8125rem] leading-5 text-clay">
                    <Icon name="alert" size={15} className="mt-0.5 shrink-0" />
                    {hasNativeCoreBridge()
                      ? "当前私钥未设置解锁口令（新保存的本地密钥记录使用设备本地密钥封装存储，历史未迁移记录在重新保存或设置口令前仍按原格式读取）。建议前往「锁定与数据保护」设置口令以提供独立解锁保护。"
                      : "当前私钥以明文保存在本机浏览器存储中。建议前往「锁定与数据保护」设置口令加密保护。"}
                  </p>
                )}
              </Section>

              <Section title="密钥交换与备份">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-1 rounded-lg border border-line bg-surface pr-1">
                    <span className="px-2.5 text-[0.8125rem] text-body">我的公钥</span>
                    <CopyButton text={identity.publicKey} label="复制" />
                  </div>
                  <button type="button" className={secondaryBtnCls} onClick={exportPublicKey}>
                    <Icon name="download" size={15} />
                    导出公钥
                  </button>
                  <button
                    type="button"
                    className={backingUp ? secondaryBtnCls : primaryBtnCls}
                    aria-expanded={backingUp}
                    onClick={() => { setBackingUp(!backingUp); setBackupPass(""); setBackupError(""); }}
                    disabled={!unlocked}
                  >
                    <Icon name="shield" size={15} />
                    导出完整加密备份
                  </button>
                </div>
                {backingUp && (
                  <div className="mt-3 rounded-xl bg-linen p-3.5 ring-1 ring-line">
                    <ExportScopeSummary compact messagesByConv={messages} fileTransfers={fileTransfers} />
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="完整备份加密口令（至少 6 位）" hint="将使用此口令独立封装整个备份，新设备恢复时仅需输入此备份口令">
                        <input
                          type="password"
                          className={inputCls + " w-60"}
                          value={backupPass}
                          onChange={(e) => setBackupPass(e.target.value)}
                        />
                      </Field>
                      <PassphraseStrength value={backupPass} />
                      <button type="button" className={primaryBtnCls} onClick={submitFullBackup} disabled={backupPass.length < 6}>
                        加密并导出
                      </button>
                      <button type="button" className={secondaryBtnCls} onClick={() => { setBackingUp(false); setBackupPass(""); setBackupError(""); }}>
                        取消
                      </button>
                    </div>
                    {backupError && <p className="mt-2 text-xs text-danger">{backupError}</p>}
                  </div>
                )}
                <p className="mt-2.5 text-[0.75rem] leading-5 text-muted">
                  「完整加密备份」同时包含 OpenPGP 私钥、抗量子身份锚与组织证书，可在新设备无损恢复身份。
                </p>
                <ExportScopeSummary
                  messagesByConv={messages}
                  fileTransfers={fileTransfers}
                  enabled={inSettingsDetail && activeTab === "identity"}
                />
                <details className="deploy-details mt-3">
                  <summary>仅导出经典 OpenPGP 私钥（.asc，不含抗量子密钥环）</summary>
                  <div className="mt-2.5">
                    <button type="button" className={secondaryBtnCls} onClick={exportPrivateKey}>
                      <Icon name="key" size={15} />
                      仅导出 PGP 私钥（.asc）
                    </button>
                  </div>
                </details>
              </Section>

              <Section title="多身份与本机安全状态">
                <div className="space-y-4" data-testid="settings-multi-identity-security">
                  <div className="protection-card space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-[0.875rem] font-semibold text-ink">本机多身份档案（严格单活隔离）</div>
                        <p className="mt-0.5 text-[0.75rem] leading-5 text-muted">
                          每个身份使用独立数据库与附件沙箱；切换身份前会立即断网、锁定并清零当前内存密钥。
                        </p>
                      </div>
                      {typeof createProfile === "function" && (
                        <button
                          type="button"
                          className={secondaryBtnCls}
                          data-testid="settings-add-profile-btn"
                          disabled={creatingProfile}
                          onClick={async () => {
                            if (creatingProfile) return;
                            setCreatingProfile(true);
                            try {
                              await createProfile();
                            } catch (e) {
                              toast(String(e).replace(/^Error:\s*/, ""), "error");
                            } finally {
                              setCreatingProfile(false);
                            }
                          }}
                        >
                          <Icon name="plus" size={14} />
                          {creatingProfile ? "创建中…" : "添加新身份"}
                        </button>
                      )}
                    </div>

                    <div className="divide-y divide-line rounded-xl border border-line bg-surface">
                      {profiles.map((p) => {
                        const isActive = p.id === activeProfileId;
                        const isEditing = editingProfileId === p.id;
                        return (
                          <div
                            key={p.id}
                            className="flex flex-wrap items-center gap-3 px-3.5 py-2.5"
                            data-testid={`settings-profile-row-${p.id}`}
                          >
                            <Avatar name={p.label} size={32} />
                            <div className="min-w-0 flex-1">
                              {isEditing ? (
                                <form
                                  className="flex flex-wrap items-center gap-2"
                                  onSubmit={async (e) => {
                                    e.preventDefault();
                                    if (!renameProfileLabel || !profileLabelDraft.trim() || savingProfileLabel) return;
                                    setSavingProfileLabel(true);
                                    try {
                                      await renameProfileLabel(p.id, profileLabelDraft.trim());
                                      setEditingProfileId(null);
                                      toast("身份名称已更新", "success");
                                    } catch (err) {
                                      toast(String(err).replace(/^Error:\s*/, ""), "error");
                                    } finally {
                                      setSavingProfileLabel(false);
                                    }
                                  }}
                                >
                                  <input
                                    type="text"
                                    className={inputCls + " min-h-8 w-44 py-1 text-[0.8125rem]"}
                                    aria-label="新身份标签"
                                    maxLength={64}
                                    value={profileLabelDraft}
                                    onChange={(e) => setProfileLabelDraft(e.target.value)}
                                  />
                                  <button type="submit" className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"} disabled={savingProfileLabel || !profileLabelDraft.trim()}>
                                    保存
                                  </button>
                                  <button type="button" className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"} onClick={() => setEditingProfileId(null)}>
                                    取消
                                  </button>
                                </form>
                              ) : (
                                <>
                                  <div className="flex items-center gap-2">
                                    <span className="truncate text-[0.875rem] font-medium text-ink">{p.label}</span>
                                    {isActive && (
                                      <span className="rounded-full bg-peach px-2 py-0.5 text-[0.75rem] font-medium text-clay">
                                        当前
                                      </span>
                                    )}
                                  </div>
                                  <div className="font-mono text-[0.75rem] text-muted">
                                    {p.fingerprintPrefix ? p.fingerprintPrefix.slice(0, 12).toUpperCase() : "未初始化密钥"}
                                  </div>
                                </>
                              )}
                            </div>
                            {!isEditing && (
                              <div className="flex flex-wrap items-center gap-1.5">
                                {!isActive && typeof switchProfile === "function" && (
                                  <button
                                    type="button"
                                    className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
                                    data-testid={`settings-switch-profile-${p.id}`}
                                    onClick={async () => {
                                      try {
                                        await switchProfile(p.id);
                                      } catch (e) {
                                        toast(String(e).replace(/^Error:\s*/, ""), "error");
                                      }
                                    }}
                                  >
                                    切换
                                  </button>
                                )}
                                {typeof renameProfileLabel === "function" && (
                                  <button
                                    type="button"
                                    className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
                                    data-testid={`settings-rename-profile-${p.id}`}
                                    onClick={() => {
                                      setEditingProfileId(p.id);
                                      setProfileLabelDraft(p.label);
                                    }}
                                  >
                                    重命名
                                  </button>
                                )}
                                {typeof deleteProfile === "function" && p.id !== "default" && (
                                  <button
                                    type="button"
                                    className="button secondary min-h-8 px-2.5 text-xs text-danger"
                                    data-testid={`settings-delete-profile-${p.id}`}
                                    onClick={() => setDeleteProfileTarget({ id: p.id, label: p.label, isActive })}
                                  >
                                    移除
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    {deleteProfileTarget && deleteProfile && (
                      <ConfirmDialog
                        title={`移除身份「${deleteProfileTarget.label}」？`}
                        description={
                          deleteProfileTarget.isActive
                            ? "将立即锁定当前会话并永久删除该身份的本机私钥、消息与附件，随后自动切换至其他已有身份（或返回空引导页）。其他身份档案不受影响。"
                            : "将永久删除该身份的本机私钥、消息与附件，此操作不可撤销。当前正在使用的身份不受影响。"
                        }
                        action="确认移除"
                        onConfirm={async () => {
                          await deleteProfile(deleteProfileTarget.id);
                          toast(`已移除身份「${deleteProfileTarget.label}」`, "success");
                        }}
                        onClose={() => setDeleteProfileTarget(null)}
                      />
                    )}
                  </div>

                  <div className="protection-card space-y-2.5" data-testid="settings-security-posture">
                    <div className="text-[0.875rem] font-semibold text-ink">本机安全防护状态</div>
                    <div className="security-posture-grid">
                      <div className="security-posture-item">
                        <span className="text-[0.75rem] text-muted">内存密钥保护</span>
                        <span className="text-[0.8125rem] font-medium text-ink">
                          {securityPosture?.ramEncryptedCustody
                            ? "加密驻留 · 用完即清"
                            : "浏览器 JS 内存（无原生隔离）"}
                        </span>
                      </div>
                      <div className="security-posture-item">
                        <span className="text-[0.75rem] text-muted">口令防暴力破解</span>
                        <span className="text-[0.8125rem] font-medium text-ink">
                          {securityPosture?.kdfDefault === "ARGON2ID"
                            ? "高强度防破解（Argon2id · 32 MiB）"
                            : securityPosture?.kdfDefault ?? "Argon2id（32 MiB）"}
                        </span>
                      </div>
                      <div className="security-posture-item">
                        <span className="text-[0.75rem] text-muted">系统防内存窥探</span>
                        <span className="text-[0.8125rem] font-medium text-ink">
                          {securityPosture
                            ? [
                                securityPosture.coreDumpDisabled ? "已禁崩溃转储" : "未禁崩溃转储",
                                securityPosture.mlockSupported
                                  ? "系统支持锁页（当前密钥尚未锁页）"
                                  : "不支持锁页",
                                securityPosture.dumpableDisabled ? "已禁进程转储（PR_SET_DUMPABLE=0）" : null,
                                securityPosture.debuggerAttachBlocked ? "已禁调试附加" : null,
                              ]
                                .filter(Boolean)
                                .join(" · ")
                            : "检测中"}
                        </span>
                      </div>
                      <div className="security-posture-item">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[0.75rem] text-muted">密钥保管库与云备份排除</span>
                          {(() => {
                            const info = describeKeystoreBackend(
                              securityPosture?.keystoreBackend,
                              securityPosture?.backupExcluded,
                            );
                            return (
                              <span
                                data-testid="settings-keystore-badge"
                                data-tone={info.tone}
                                className={
                                  info.tone === "ok"
                                    ? "security-posture-badge security-posture-badge-ok"
                                    : "security-posture-badge security-posture-badge-warn"
                                }
                              >
                                {info.badge}
                              </span>
                            );
                          })()}
                        </div>
                        <span className="text-[0.8125rem] font-medium text-ink">
                          {
                            describeKeystoreBackend(
                              securityPosture?.keystoreBackend,
                              securityPosture?.backupExcluded,
                            ).detail
                          }
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              </Section>
            </div>

            {/* 2. 锁定与数据保护 */}
            <div
              role={isCompactViewport ? undefined : "tabpanel"}
              id={`${tabId}-panel-security`}
              aria-labelledby={isCompactViewport ? undefined : `${tabId}-tab-security`}
              hidden={activeTab !== "security"}
            >
              <Section title="访问口令">
                <form
                  className="flex flex-col gap-3 sm:flex-row sm:items-end"
                  onChange={() => setPassError("")}
                  onSubmit={(event) => { event.preventDefault(); if (canChangePass) void submitChangePass(); }}
                >
                  <div className="flex-1 space-y-2.5">
                    {identity.hasPassphrase && (
                      <Field label="当前口令">
                        <input type="password" autoComplete="current-password" readOnly={securityBusy} className={inputCls} value={oldPass} onChange={(e) => setOldPass(e.target.value)} />
                      </Field>
                    )}
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <Field label="新口令（至少 6 位）">
                        <input type="password" autoComplete="new-password" readOnly={securityBusy} className={inputCls} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
                      </Field>
                      <Field label="确认新口令">
                        <input type="password" autoComplete="new-password" readOnly={securityBusy} className={inputCls} value={newPass2} onChange={(e) => setNewPass2(e.target.value)} />
                      </Field>
                    </div>
                    <PassphraseStrength value={newPass} />
                  </div>
                  <button type="submit" className={removePass ? "button secondary text-danger" : primaryBtnCls} disabled={!canChangePass}>
                    {changingPass && <Spinner />}
                    {changingPass ? "保存中…" : removePass ? "移除口令" : identity.hasPassphrase ? "修改口令" : "设置口令"}
                  </button>
                </form>
                {passError && <p role="alert" className="error mt-2">{passError}</p>}
                <p className="mt-2 text-[0.75rem] text-muted">
                  {identity.hasPassphrase && "如需移除保护，只填写当前口令。"}口令仅用于保护本机私钥。
                </p>
                {confirmRemovePass && (
                  <ConfirmDialog
                    title="移除私钥口令？"
                    description={
                      hasNativeCoreBridge()
                        ? "移除口令后，本机将改用设备本地密钥封装保存私钥，启动密鸽时无需再输入口令，且已配置的备用抹除口令与错误次数保护会同步关闭。"
                        : "私钥将以明文保存在本机浏览器存储中，启动密鸽时无需再输入口令，且已配置的备用抹除口令与错误次数保护会同步关闭。"
                    }
                    action="移除口令"
                    onConfirm={async () => { await changePass(oldPass, ""); setOldPass(""); }}
                    onClose={() => setConfirmRemovePass(false)}
                  />
                )}
              </Section>

              <Section title="锁定与数据保护">
                <div className="space-y-3">
                  {/* 自动锁定 */}
                  <div className="protection-card space-y-3">
                    <div>
                      <div className="text-[0.875rem] font-semibold text-ink">自动锁定</div>
                      <p className="mt-1 text-[0.75rem] leading-5 text-muted">
                        锁定后会立即清除内存中的解密密钥与会话视图，下次打开需重新输入访问口令。
                      </p>
                    </div>
                    <Field label="无操作自动锁定">
                      <select
                        className={inputCls + " w-44"}
                        value={String(settings.autoLockMins ?? 0)}
                        disabled={!identity.hasPassphrase}
                        onChange={async (e) => {
                          const mins = Number(e.target.value);
                          try {
                            await setSetting("autoLockMins", mins);
                            toast(mins > 0 ? `已设为闲置 ${mins} 分钟后自动锁定` : "已关闭无操作自动锁定", "success");
                          } catch {
                            toast("未能保存自动锁定设置，请重试", "error");
                          }
                        }}
                      >
                        <option value="0">关闭</option>
                        <option value="1">1 分钟</option>
                        <option value="5">5 分钟</option>
                        <option value="15">15 分钟</option>
                        <option value="30">30 分钟</option>
                      </select>
                    </Field>
                    <div className="border-t border-line pt-3">
                      <Switch
                        label="切换至后台或最小化时立即锁定"
                        checked={!!settings.lockOnBlur}
                        disabled={!identity.hasPassphrase}
                        onChange={async (next) => {
                          try {
                            await setSetting("lockOnBlur", next);
                            toast(next ? "已开启切换后台立即锁定" : "已关闭切换后台自动锁定", "success");
                          } catch {
                            toast("未能保存自动锁定设置，请重试", "error");
                          }
                        }}
                      />
                    </div>
                  </div>

                  {/* 备用抹除口令 */}
                  <div className="protection-card">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-[0.875rem] font-semibold text-ink">备用抹除口令</span>
                          <span
                            className={
                              protection.hasWipePassphrase
                                ? "rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe"
                                : "rounded-full bg-linen px-2 py-0.5 text-[0.75rem] font-medium text-muted"
                            }
                          >
                            {protection.hasWipePassphrase ? "已启用" : "未设置"}
                          </span>
                        </div>
                        <p className="mt-1 text-[0.75rem] leading-5 text-muted">
                          普通访问口令用于解锁。备用抹除口令不能解锁或找回数据，请勿在锁屏页试用。在锁屏页输入此备用口令时，将立即不可逆地销毁本机私钥、全部消息、联系人与附件文件，且无法恢复。
                        </p>
                      </div>
                      {identity.hasPassphrase && (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            className={secondaryBtnCls}
                            onClick={() => {
                              setWipeRiskAccepted(false);
                              setEditingWipePass((v) => !v);
                              setWipePassError("");
                              setWipeMainPass("");
                              setWipeNewPass("");
                              setWipeNewPass2("");
                            }}
                          >
                            <Icon name="shield" size={14} />
                            {protection.hasWipePassphrase ? "修改备用口令" : "设置备用口令"}
                          </button>
                          {protection.hasWipePassphrase && (
                            <button
                              type="button"
                              className={secondaryBtnCls + " text-danger hover:bg-blush"}
                              onClick={() => setConfirmClearWipePass(true)}
                            >
                              关闭
                            </button>
                          )}
                        </div>
                      )}
                    </div>

                    {!identity.hasPassphrase && (
                      <p className="mt-2.5 rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay">
                        请先在上方设置访问口令，再启用备用抹除口令与连续输错自动抹掉数据保护。
                      </p>
                    )}

                    {editingWipePass && identity.hasPassphrase && (
                      <form
                        className="mt-3 space-y-2.5 border-t border-line pt-3"
                        onSubmit={(event) => {
                          event.preventDefault();
                          if (!savingWipePass) void submitWipePassphrase();
                        }}
                      >
                        <Field label="当前访问口令">
                          <input
                            type="password"
                            autoComplete="current-password"
                            className={inputCls}
                            readOnly={savingWipePass}
                            value={wipeMainPass}
                            onChange={(e) => {
                              setWipeMainPass(e.target.value);
                              setWipePassError("");
                            }}
                          />
                        </Field>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <Field label="备用抹除口令（至少 6 位）">
                            <input
                              type="password"
                              autoComplete="off"
                              className={inputCls}
                              readOnly={savingWipePass}
                              value={wipeNewPass}
                              onChange={(e) => {
                                setWipeNewPass(e.target.value);
                                setWipePassError("");
                              }}
                              placeholder="请勿与访问口令相同"
                            />
                          </Field>
                          <Field label="确认备用抹除口令">
                            <input
                              type="password"
                              autoComplete="off"
                              className={inputCls}
                              readOnly={savingWipePass}
                              value={wipeNewPass2}
                              onChange={(e) => {
                                setWipeNewPass2(e.target.value);
                                setWipePassError("");
                              }}
                            />
                          </Field>
                        </div>
                        <label className="confirm-checkbox-row flex items-center gap-2 text-sm text-danger">
                          <input type="checkbox" checked={wipeRiskAccepted} disabled={savingWipePass}
                            onChange={event => setWipeRiskAccepted(event.target.checked)} />
                          我已了解，输入备用抹除口令会永久销毁本机数据
                        </label>
                        {wipePassError && <p role="alert" className="error">{wipePassError}</p>}
                        <div className="flex flex-wrap gap-2">
                          <button type="submit" className={secondaryBtnCls} disabled={securityBusy || !wipeMainPass || wipeNewPass.length < 6 || !wipeRiskAccepted}>
                            {savingWipePass && <Spinner />}
                            {savingWipePass ? "保存中…" : "保存备用抹除口令"}
                          </button>
                          <button type="button" className={secondaryBtnCls} disabled={securityBusy} onClick={() => setEditingWipePass(false)}>
                            取消
                          </button>
                        </div>
                      </form>
                    )}

                    {confirmClearWipePass && (
                      <ConfirmDialog
                        title="关闭备用抹除口令？"
                        description="关闭后，锁屏页将不再响应原备用抹除口令。请输入当前访问口令后选择「关闭备用口令」确认。"
                        action="关闭备用口令"
                        passphraseLabel="当前访问口令"
                        onConfirm={async (pass) => {
                          if (!pass) throw new Error("请输入当前访问口令");
                          await clearWipePassphrase(pass);
                        }}
                        onClose={() => setConfirmClearWipePass(false)}
                      />
                    )}
                  </div>

                  {/* 连续输错自动抹掉数据 */}
                  <div className="protection-card">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-[0.875rem] font-semibold text-ink">连续输错自动抹掉数据</span>
                          <span
                            className={
                              protection.failedWipeLimit > 0
                                ? "rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe"
                                : "rounded-full bg-linen px-2 py-0.5 text-[0.75rem] font-medium text-muted"
                            }
                          >
                            {protection.failedWipeLimit > 0 ? `连续 ${protection.failedWipeLimit} 次` : "关闭"}
                          </span>
                        </div>
                        <p className="mt-1 text-[0.75rem] leading-5 text-muted">
                          连续输错访问口令达到设定次数后，自动销毁本机私钥、全部会话记录与附件文件。
                        </p>
                      </div>
                    </div>
                    {identity.hasPassphrase && (
                      <form
                        className="mt-3 flex flex-wrap items-end gap-2"
                        onSubmit={(event) => {
                          event.preventDefault();
                          if (!savingFailLimit) void submitFailedWipeLimit();
                        }}
                      >
                        <Field label="错误次数阈值">
                          <select
                            className={inputCls + " w-44"}
                            value={failLimitDraft}
                            disabled={securityBusy}
                            onChange={(e) => {
                              setFailLimitDraft(e.target.value);
                              setFailLimitError("");
                            }}
                          >
                            {failLimitOptions.map((n) => (
                              <option key={n} value={String(n)}>
                                {n === 0 ? "关闭" : n === 10 ? "10 次（推荐）" : `${n} 次`}
                              </option>
                            ))}
                          </select>
                        </Field>
                        {Number(failLimitDraft) !== protection.failedWipeLimit && (
                          <>
                            <Field label="验证当前访问口令">
                              <input
                                type="password"
                                autoComplete="current-password"
                                className={inputCls + " w-48"}
                                readOnly={securityBusy}
                                value={failLimitMainPass}
                                onChange={(e) => {
                                  setFailLimitMainPass(e.target.value);
                                  setFailLimitError("");
                                }}
                                placeholder="输入访问口令确认"
                              />
                            </Field>
                            <button type="submit" className={secondaryBtnCls} disabled={securityBusy || !failLimitMainPass}>
                              {savingFailLimit && <Spinner />}
                              {savingFailLimit ? "保存中…" : "保存"}
                            </button>
                          </>
                        )}
                      </form>
                    )}
                    {failLimitError && <p role="alert" className="error mt-2">{failLimitError}</p>}
                  </div>
                </div>
              </Section>

              <Section title="通知与离线唤醒">
                <div className="space-y-3">
                  <div className="protection-card space-y-3">
                    <Switch
                      label="零明文系统通知"
                      description="收到新消息且处于后台或非当前会话时，仅提示「密鸽 · 收到一条新的加密消息」，绝不包含发送者、正文或文件名。"
                      checked={settings.desktopNotifications !== false}
                      onChange={async (next) => {
                        try {
                          await setSetting("desktopNotifications", next);
                          toast(next ? "已开启零明文系统通知" : "已关闭系统通知", "success");
                        } catch {
                          toast("未能保存通知设置，请重试", "error");
                        }
                      }}
                    />
                    <div className="border-t border-line pt-3">
                      <Switch
                        label="端到端加密已读回执"
                        description="遵循双向互惠规则：关闭后不再向对方发送已读回执，同时也不会以高亮双勾区分对方是否已读。"
                        checked={settings.readReceipts !== false}
                        onChange={async (next) => {
                          try {
                            await setSetting("readReceipts", next);
                            toast(next ? "已开启加密已读回执" : "已关闭加密已读回执", "success");
                          } catch {
                            toast("未能保存已读回执设置，请重试", "error");
                          }
                        }}
                      />
                    </div>
                  </div>

                  <div className="protection-card space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-[0.875rem] font-semibold text-ink">离线唤醒推送（Bark / ntfy / UnifiedPush / Webhook）</div>
                        <p className="mt-1 text-[0.75rem] leading-5 text-muted">
                          仅在真实私聊/群聊消息离线入队时向你的 HTTPS 端点发送固定无明文唤醒提示（15 秒冷却去抖）。地址仅加密保存于当前身份档案。
                        </p>
                      </div>
                      <span
                        className={
                          relayStatus === "online" && pushWakeupSupported && pushWakeupEnabledOnServer
                            ? "rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe"
                            : "rounded-full bg-linen px-2 py-0.5 text-[0.75rem] font-medium text-muted"
                        }
                      >
                        {relayStatus !== "online"
                          ? pushWebhookUrl ? "已保存（待连接同步）" : "未配置"
                          : !pushWakeupSupported
                            ? "中继暂不支持"
                            : pushWakeupEnabledOnServer
                              ? "已在当前中继生效"
                              : "未启用"}
                      </span>
                    </div>
                    <form
                      className="space-y-2.5"
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (!savePushWebhook || savingPushWebhook) return;
                        setPushWebhookError("");
                        const trimmed = pushUrlDraft.trim();
                        if (trimmed && !/^https:\/\//i.test(trimmed)) {
                          setPushWebhookError("推送地址必须以 https:// 开头");
                          return;
                        }
                        setSavingPushWebhook(true);
                        try {
                          const res = await savePushWebhook(trimmed || null, pushKindDraft);
                          if (!res.ok) {
                            setPushWebhookError(res.error || "保存离线唤醒推送失败");
                          } else {
                            toast(
                              trimmed
                                ? relayStatus === "online"
                                  ? "已保存并同步离线唤醒推送"
                                  : "已加密保存，将在连接私人中继后自动同步"
                                : "已清除离线唤醒推送配置",
                              "success",
                            );
                          }
                        } catch (err) {
                          setPushWebhookError(err instanceof Error ? err.message : String(err));
                        } finally {
                          setSavingPushWebhook(false);
                        }
                      }}
                    >
                      <div className="flex flex-wrap items-end gap-2">
                        <Field label="推送协议">
                          <select
                            aria-label="离线唤醒推送协议"
                            className={inputCls + " w-36"}
                            value={pushKindDraft}
                            disabled={savingPushWebhook}
                            onChange={(e) => setPushKindDraft(e.target.value as PushWebhookKind)}
                          >
                            <option value="bark">Bark</option>
                            <option value="ntfy">ntfy</option>
                            <option value="unifiedpush">UnifiedPush</option>
                            <option value="webhook">通用 Webhook</option>
                          </select>
                        </Field>
                        <div className="min-w-0 flex-1">
                          <Field label="HTTPS 端点地址" hint="严禁内网、回环、链路本地地址或 URL 内嵌凭据（上限 512 字符）。">
                            <input
                              type="url"
                              className={inputCls}
                              maxLength={512}
                              disabled={savingPushWebhook}
                              value={pushUrlDraft}
                              onChange={(e) => {
                                setPushUrlDraft(e.target.value);
                                setPushWebhookError("");
                              }}
                              placeholder={
                                pushKindDraft === "unifiedpush"
                                  ? "https://up.example.org/UP?token=..."
                                  : pushKindDraft === "ntfy"
                                    ? "https://ntfy.sh/your-secret-topic"
                                    : pushKindDraft === "webhook"
                                      ? "https://your-webhook.example/hook"
                                      : "https://api.day.app/your-key"
                              }
                            />
                          </Field>
                        </div>
                      </div>
                      {pushWebhookError && <p role="alert" className="error">{pushWebhookError}</p>}
                      <div className="flex flex-wrap gap-2">
                        <button type="submit" className={secondaryBtnCls} disabled={savingPushWebhook || !unlocked}>
                          {savingPushWebhook && <Spinner />}
                          {savingPushWebhook ? "保存中…" : "保存并同步"}
                        </button>
                        {(pushWebhookUrl || pushUrlDraft) && (
                          <button
                            type="button"
                            className={secondaryBtnCls}
                            disabled={savingPushWebhook || !unlocked}
                            onClick={async () => {
                              if (!savePushWebhook) return;
                              setSavingPushWebhook(true);
                              setPushWebhookError("");
                              try {
                                const res = await savePushWebhook(null, pushKindDraft);
                                if (!res.ok) setPushWebhookError(res.error || "清除失败");
                                else {
                                  setPushUrlDraft("");
                                  toast("已清除离线唤醒推送配置", "success");
                                }
                              } catch (err) {
                                setPushWebhookError(err instanceof Error ? err.message : String(err));
                              } finally {
                                setSavingPushWebhook(false);
                              }
                            }}
                          >
                            清除配置
                          </button>
                        )}
                      </div>
                    </form>
                  </div>
                </div>
              </Section>
            </div>

            {/* 3. 设备与多端同步 */}
            <div
              role={isCompactViewport ? undefined : "tabpanel"}
              id={`${tabId}-panel-devices`}
              aria-labelledby={isCompactViewport ? undefined : `${tabId}-tab-devices`}
              hidden={activeTab !== "devices"}
            >
              <Section title="已连接设备与多端同步">
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {relayStatus !== "online" ? (
                        <span className="rounded-full bg-linen px-2.5 py-0.5 text-[0.75rem] font-medium text-muted">
                          未连接私人中继
                        </span>
                      ) : relayDeviceSyncEnabled ? (
                        <span className="rounded-full bg-sage px-2.5 py-0.5 text-[0.75rem] font-medium text-safe tabular-nums">
                          已启用多端同步 · 共 {Math.max(relayDeviceCount ?? 0, safeRelayDevices.length)} 台设备
                        </span>
                      ) : (
                        <span className="rounded-full bg-peach px-2.5 py-0.5 text-[0.75rem] font-medium text-clay">
                          当前中继版本暂不支持多端同步
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className={secondaryBtnCls}
                      disabled={relayStatus !== "online" || !relayDeviceSyncEnabled || loadingDevices}
                      onClick={async () => {
                        setLoadingDevices(true);
                        try {
                          await refreshRelayDevices();
                        } catch (e) {
                          toast(String(e).replace(/^Error:\s*/, ""), "error");
                        } finally {
                          setLoadingDevices(false);
                        }
                      }}
                    >
                      {loadingDevices ? <Spinner /> : <Icon name="refresh" size={14} />}
                      {loadingDevices ? "刷新中…" : "刷新设备列表"}
                    </button>
                  </div>

                  <PostImportChecklistCard
                    handoff={migrationHandoff}
                    onDismissHandoff={clearMigrationHandoff}
                    relayStatus={relayStatus}
                    relayConnGen={relayConnGen}
                    relayDeviceSyncEnabled={relayDeviceSyncEnabled}
                    relayDevices={safeRelayDevices}
                    currentDeviceId={deviceId}
                    outgoingHistorySync={outgoingHistorySync}
                    messagesByConv={messages}
                    fileTransfers={fileTransfers}
                    hiddenPrefsCorrupted={hiddenPrefsCorrupted}
                    enabled={inSettingsDetail && activeTab === "devices"}
                    onOpenRelay={() => window.dispatchEvent(new CustomEvent("pigeon:open-server-modal", { detail: { tab: "connect" } }))}
                    onRefreshDevices={async () => {
                      setLoadingDevices(true);
                      try {
                        await refreshRelayDevices();
                      } catch (e) {
                        toast(String(e).replace(/^Error:\s*/, ""), "error");
                      } finally {
                        setLoadingDevices(false);
                      }
                    }}
                    onRequestHistorySync={async (device) => {
                      const label = device.deviceName.trim() || `设备 ${device.deviceId.slice(0, 8)}`;
                      try {
                        return Boolean(await requestHistorySync(device.deviceId, label));
                      } catch (e) {
                        toast(String(e).replace(/^Error:\s*/, ""), "error");
                        return false;
                      }
                    }}
                    onOpenTransferCenter={() => {
                      selectTab("devices");
                      if (isCompactViewport) setMobileInDetail(true);
                      requestAnimationFrame(() => {
                        const section = transferCenterRef.current;
                        section?.focus({ preventScroll: true });
                        section?.scrollIntoView?.({ behavior: preferredScrollBehavior(), block: "start" });
                      });
                    }}
                  />

                  <div className="protection-card space-y-3">
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="当前设备名称" hint={deviceId ? `设备 ID：${deviceId.slice(0, 12)}…` : undefined}>
                        <input
                          className={inputCls + " w-56 max-w-full"}
                          maxLength={64}
                          value={deviceNameDraft}
                          onChange={(e) => setDeviceNameDraft(e.target.value)}
                          placeholder="例如：工作笔记本"
                        />
                      </Field>
                      <button
                        type="button"
                        className={secondaryBtnCls}
                        disabled={savingDeviceName || !deviceNameDraft.trim() || deviceNameDraft.trim() === safeDeviceName}
                        onClick={async () => {
                          setSavingDeviceName(true);
                          try {
                            const ok = await renameRelayDevice(deviceNameDraft.trim());
                            if (ok && relayStatus === "online") toast("设备名称已更新", "success");
                          } catch (e) {
                            toast(String(e).replace(/^Error:\s*/, ""), "error");
                          } finally {
                            setSavingDeviceName(false);
                          }
                        }}
                      >
                        {savingDeviceName && <Spinner />}
                        {savingDeviceName ? "保存中…" : "保存名称"}
                      </button>
                    </div>
                    <div className="border-t border-line pt-3">
                      <Switch
                        label="多端同步 ≤ 2 MB 图片"
                        description="关闭后其他设备仅显示附件占位卡片，节省流量与存储。"
                        checked={settings.syncSmallImages !== false}
                        onChange={async (next) => {
                          try {
                            await setSetting("syncSmallImages", next);
                            toast(next ? "已开启多端同步 ≤ 2 MB 图片" : "已关闭多端同步小图（仅同步占位元数据）", "success");
                          } catch {
                            toast("未能保存图片同步设置，请重试", "error");
                          }
                        }}
                      />
                    </div>
                  </div>

                  {relayStatus === "online" && relayDeviceSyncEnabled && (
                    <div className="space-y-2">
                      {safeRelayDevices.length === 0 ? (
                        <p className="rounded-xl bg-linen px-3.5 py-3 text-[0.8125rem] text-muted ring-1 ring-line">
                          {loadingDevices ? "正在加载已连接设备…" : "暂未获取到设备列表，请选择「刷新设备列表」。"}
                        </p>
                      ) : (
                        safeRelayDevices.map((dev) => {
                          const label = dev.deviceName.trim() || `设备 ${dev.deviceId.slice(0, 8)}`;
                          const lastSeenText = dev.lastSeenAt
                            ? new Date(dev.lastSeenAt).toLocaleString("zh-CN", {
                                month: "numeric",
                                day: "numeric",
                                hour: "2-digit",
                                minute: "2-digit",
                              })
                            : "—";
                          return (
                            <div
                              key={dev.deviceId}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface px-3.5 py-3"
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="truncate text-[0.875rem] font-medium text-ink">{label}</span>
                                  {dev.isCurrent && (
                                    <span className="rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe">
                                      本机
                                    </span>
                                  )}
                                  <span
                                    className={
                                      dev.online
                                        ? "rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe"
                                        : "rounded-full bg-linen px-2 py-0.5 text-[0.75rem] font-medium text-muted"
                                    }
                                  >
                                    {dev.online ? "在线" : "离线"}
                                  </span>
                                </div>
                                <div className="mt-0.5 text-[0.75rem] text-muted tabular-nums">
                                  <span className="font-mono">{dev.deviceId.slice(0, 10)}</span>
                                  <span className="mx-1.5">·</span>
                                  <span>最近活跃：{lastSeenText}</span>
                                </div>
                              </div>
                              {!dev.isCurrent && (
                                <div className="flex shrink-0 flex-wrap items-center gap-2">
                                  {dev.online && (
                                    <button
                                      type="button"
                                      className={secondaryBtnCls}
                                      onClick={() => {
                                        void requestHistorySync(dev.deviceId, label).catch((e) =>
                                          toast(String(e).replace(/^Error:\s*/, ""), "error"),
                                        );
                                      }}
                                    >
                                      <Icon name="download" size={14} />
                                      同步历史记录
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className={secondaryBtnCls + " text-danger hover:bg-blush"}
                                    onClick={() => setRevokeDeviceTarget({ deviceId: dev.deviceId, deviceName: label })}
                                  >
                                    移除
                                  </button>
                                </div>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  )}

                  {revokeDeviceTarget && (
                    <ConfirmDialog
                      title={`移除设备「${revokeDeviceTarget.deviceName}」？`}
                      description="移除后将立即断开该设备与当前私人中继的连接，并清除该设备的中继会话令牌与离线待收队列（不会删除该设备本地已保存的数据）。"
                      action="确认移除"
                      onConfirm={async () => {
                        const ok = await revokeRelayDevice(revokeDeviceTarget.deviceId);
                        if (ok) toast(`已移除设备「${revokeDeviceTarget.deviceName}」`, "success");
                      }}
                      onClose={() => setRevokeDeviceTarget(null)}
                    />
                  )}
                </div>
              </Section>

              <div ref={transferCenterRef} id="transfer-center-section" role="region" aria-label="离线与传输中心" tabIndex={-1}>
                <Section title="离线与传输中心">
                  <TransferCenter active={inSettingsDetail && activeTab === "devices"} />
                </Section>
              </div>
            </div>

            {/* 4. 高级密码学与传输 */}
            <div
              role={isCompactViewport ? undefined : "tabpanel"}
              id={`${tabId}-panel-advanced`}
              aria-labelledby={isCompactViewport ? undefined : `${tabId}-tab-advanced`}
              hidden={activeTab !== "advanced"}
            >
              <Section title="抗量子密钥与信任">
                <p className="hint mb-3">使用新版密鸽的双方会同时获得两层加密保护，降低聊天内容在未来被量子计算机解开的风险。</p>
                {identity.revokedAt ? (
                  <div className="mb-3 rounded-xl bg-blush px-3.5 py-2.5 text-[0.8125rem] text-danger">
                    本身份已于 {new Date(identity.revokedAt).toLocaleString("zh-CN")} 吊销，所有发送功能已禁用。
                  </div>
                ) : null}
                <details className="tech-details mb-3">
                  <summary>查看技术细节</summary>
                <p className="hint mb-3">抗量子混合加密 X25519 + ML-KEM-768，双签名 Ed25519 + ML-DSA-65</p>
                <div className="mb-3 space-y-2.5">
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-[0.8125rem] font-medium text-body">长期身份锚（用于安全码 v2，轮换预钥不变）</span>
                      <CopyButton text={pqAnchor ?? ""} label="复制" />
                    </div>
                    <div className="break-all rounded-xl bg-linen px-3.5 py-2.5 font-mono text-[0.75rem] leading-5 tracking-wide text-body ring-1 ring-line">
                      {pqAnchor ?? "尚未生成（解锁后自动生成）"}
                    </div>
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-[0.75rem] font-medium text-muted">当前封装代次指纹（pqFpr）</span>
                      <CopyButton text={pqFpr ?? ""} label="复制" />
                    </div>
                    <div className="break-all rounded-xl bg-linen px-3.5 py-2 font-mono text-[0.75rem] leading-5 tracking-wide text-muted ring-1 ring-line">
                      {pqFpr ?? "尚未生成"}
                    </div>
                  </div>
                  <p className="mt-1.5 text-[0.75rem] leading-5 text-muted">
                    当前封装预钥代次：<strong>#{prekeyGen}</strong>
                    {prekeyLastRotatedAt > 0 && (
                      <> · 最近轮换：{new Date(prekeyLastRotatedAt).toLocaleDateString("zh-CN")}</>
                    )}
                    。长期身份锚保持不变，滚动不会使已核验安全码失效。
                  </p>
                </div>

                </details>
                {/* 窗口级前向保密（自动周期轮换 + 到期擦除）与流量长度填充 */}
                <div className="protection-card space-y-3 mb-3">
                  <div className="text-[0.875rem] font-semibold text-ink">定期更换加密密钥</div>
                  <p className="hint">自动更换收信密钥并在宽限期后清除旧密钥，可减少密钥泄露时受影响的历史消息。好友的安全码不会改变。</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="flex flex-col gap-1 text-xs text-body">
                      <span className="font-medium text-ink">自动轮换封装预钥周期</span>
                      <select
                        aria-label="自动轮换封装预钥周期"
                        className={inputCls + " py-1.5 text-xs"}
                        value={String(settings.autoRotatePrekeyDays ?? 7)}
                        disabled={!unlocked}
                        onChange={async (e) => {
                          const days = Number(e.target.value);
                          try {
                            await setSetting("autoRotatePrekeyDays", days);
                            toast(days > 0 ? `已开启每 ${days} 天自动轮换预钥` : "已关闭自动轮换预钥", "success");
                          } catch {
                            toast("未能保存预钥轮换周期", "error");
                          }
                        }}
                      >
                        <option value="0">关闭（仅手动滚动）</option>
                        <option value="7">每 7 天自动轮换（推荐）</option>
                        <option value="14">每 14 天自动轮换</option>
                        <option value="30">每 30 天自动轮换</option>
                      </select>
                    </label>
                    <label className="flex flex-col gap-1 text-xs text-body">
                      <span className="font-medium text-ink">过期旧预钥宽限期</span>
                      <select
                        aria-label="过期旧预钥宽限期"
                        className={inputCls + " py-1.5 text-xs"}
                        value={String(settings.prekeyGraceDays ?? 14)}
                        disabled={!unlocked}
                        onChange={async (e) => {
                          const days = Number(e.target.value);
                          try {
                            await setSetting("prekeyGraceDays", days);
                            toast(`旧预钥解密宽限期已设为 ${days} 天（到期自动擦除，最多保留 8 个旧代次）`, "success");
                          } catch {
                            toast("未能保存预钥宽限期", "error");
                          }
                        }}
                      >
                        <option value="1">1 天</option>
                        <option value="3">3 天</option>
                        <option value="7">7 天</option>
                        <option value="14">14 天（默认）</option>
                        <option value="30">30 天</option>
                      </select>
                    </label>
                  </div>
                  <details className="tech-details">
                    <summary>查看技术细节</summary>
                  <p className="text-[0.75rem] leading-5 text-muted tabular-nums">
                    旧封装预钥在宽限期内最多同时保留最近 <strong>8 个历史代次</strong>（当前已保留 {retiringPrekeyCount} / 8 个）；若在宽限期内密集手动轮换超过 8 次，最旧代次将被提前淘汰。
                  </p>
                  </details>
                  {relayDeviceCount > 1 ? (
                    <p className="text-[0.75rem] leading-5 text-clay">
                      检测到多设备同步（{relayDeviceCount} 台设备），为避免其他设备无法解密新消息，自动周期轮换已暂停；请手动滚动后导出加密备份同步至其他设备（已过期旧预钥仍会到期自动擦除）。
                    </p>
                  ) : (relayStatus !== "online" || !relayDeviceSyncEnabled || relayDeviceCount !== 1) && (
                    <p className="text-[0.75rem] leading-5 text-muted">
                      自动周期轮换仅在连接支持多设备感知的私人中继并确认单设备在线时激活；离线/单房间或旧中继模式下已暂停自动轮换，若有多台设备，手动滚动后请重新导出完整加密备份同步至其他设备。
                    </p>
                  )}
                  <div className="border-t border-line pt-3">
                    <Switch
                      label="隐藏短消息的真实长度"
                      description="让旁观者更难从流量大小猜出消息或已读回执的长度，会稍微增加流量。"
                      checked={settings.padSealedMessages !== false}
                      onChange={async (next) => {
                        try {
                          await setSetting("padSealedMessages", next);
                          toast(next ? "已开启密文分档随机填充" : "已关闭密文分档填充", "success");
                        } catch {
                          toast("未能保存密文填充设置", "error");
                        }
                      }}
                    />
                    <details className="tech-details">
                      <summary>查看技术细节</summary>
                      PigeonSeal v2 分档随机填充（512 B / 2 KiB / 8 KiB），兼容旧版客户端。
                    </details>
                  </div>
                </div>

                <button
                  type="button"
                  className={secondaryBtnCls}
                  onClick={() => {
                    if (rotatingKeys) return;
                    if (relayDeviceCount > 1 || retiringPrekeyCount >= 8) {
                      setConfirmRotatePrekey(true);
                    } else {
                      setRotatingKeys(true);
                      void rotateKeys()
                        .catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))
                        .finally(() => setRotatingKeys(false));
                    }
                  }}
                  disabled={!unlocked || rotatingKeys}
                >
                  {rotatingKeys ? <Spinner /> : <Icon name="key" size={15} />}
                  {rotatingKeys ? "滚动中…" : "立即滚动封装钥"}
                </button>
                {confirmRotatePrekey && (
                  <ConfirmDialog
                    title={
                      relayDeviceCount > 1 && retiringPrekeyCount >= 8
                        ? "确认在多设备且达 8 代上限时滚动封装钥？"
                        : relayDeviceCount > 1
                          ? "确认在多设备环境下滚动封装钥？"
                          : "确认滚动封装钥（将提前淘汰最旧历史代次）？"
                    }
                    description={[
                      relayDeviceCount > 1
                        ? `当前账号在私人中继上已登记 ${relayDeviceCount} 台设备。滚动封装钥会发布新的公开封装钥，但其他设备不会自动获得新的封装私钥。一旦联系人开始使用新密钥加密，其他设备将无法解密新消息，直到你在本机导出更新后的完整加密身份备份并在这些设备上重新导入。`
                        : "",
                      retiringPrekeyCount >= 8
                        ? `本机当前已保留 ${retiringPrekeyCount} 个旧封装代次（已达最多 8 个历史代次上限）。继续滚动将提前淘汰最旧的宽限期代次（即使尚未满 ${settings.prekeyGraceDays ?? 14} 天宽限期），使用该旧代次加密且尚未拉取的离线消息可能无法解密。`
                        : `本机旧封装钥最多保留 ${settings.prekeyGraceDays ?? 14} 天且不超过 8 个历史代次，用于解密过渡消息。`,
                    ]
                      .filter(Boolean)
                      .join(" ")}
                    action="继续滚动"
                    onConfirm={async () => {
                      if (rotatingKeys) return;
                      const confirmedEviction = retiringPrekeyCount >= 8;
                      setRotatingKeys(true);
                      try {
                        await rotateKeys({ confirmEvictRetiring: confirmedEviction });
                      } catch (e) {
                        toast(String(e).replace(/^Error:\s*/, ""), "error");
                      } finally {
                        setRotatingKeys(false);
                      }
                    }}
                    onClose={() => setConfirmRotatePrekey(false)}
                  />
                )}

                {/* 组织与信任链 */}
                <div className="mt-5 border-t border-line pt-4">
                  <p className="hint">团队管理员可以为同事证明身份。个人使用时，只需与好友核对安全码。</p>
                  <details className="tech-details">
                    <summary>查看技术细节与组织管理</summary>
                  <div className="mb-2 flex items-center gap-2">
                    <span className="text-[0.875rem] font-semibold text-ink">组织与信任链（上下级）</span>
                    {myOrg && (
                      <span className="rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe">
                        {myOrg.org} · {myOrg.role}
                      </span>
                    )}
                  </div>
                  {!myOrg ? (
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="组织名称">
                        <input
                          className={inputCls + " w-56"}
                          value={orgName}
                          onChange={(e) => setOrgName(e.target.value)}
                          placeholder="例如：信息安全部"
                        />
                      </Field>
                      <button
                        type="button"
                        className={secondaryBtnCls}
                        disabled={!unlocked || !orgName.trim()}
                        onClick={() => createOrg(orgName).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                      >
                        建立组织（根证书）
                      </button>
                    </div>
                  ) : (
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="为联系人签发证书">
                        <select className={inputCls + " w-44"} value={certTarget} onChange={(e) => setCertTarget(e.target.value)}>
                          <option value="">选择联系人…</option>
                          {contacts.filter((c) => c.fingerprint).map((c) => (
                            <option key={c.id} value={c.id}>{c.name}</option>
                          ))}
                        </select>
                      </Field>
                      <Field label="角色">
                        <select
                          className={inputCls + " w-28"}
                          value={certRole}
                          onChange={(e) => setCertRole(e.target.value as "admin" | "member")}
                        >
                          {myOrg.role === "root" && <option value="admin">admin</option>}
                          <option value="member">member</option>
                        </select>
                      </Field>
                      <button
                        type="button"
                        className={secondaryBtnCls}
                        disabled={!unlocked || !certTarget}
                        onClick={() => issueCertTo(Number(certTarget), certRole).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                      >
                        签发
                      </button>
                    </div>
                  )}
                  <p className="mt-2 text-[0.75rem] leading-5 text-muted">
                    证书链从根管理员（root）到管理员（admin）再到成员（member），均由 Ed25519 和 ML-DSA 双签绑定。同级之间请当面比对安全码。
                  </p>
                  </details>
                </div>

                {/* 吊销他人（二次确认防误操作） */}
                <div className="mt-5 border-t border-line pt-4">
                  <span className="mb-2 block text-[0.875rem] font-semibold text-ink">吊销联系人（需组织管理员权限）</span>
                  <div className="flex flex-wrap items-end gap-2">
                    <Field label="联系人">
                      <select className={inputCls + " w-44"} value={revokeTarget} onChange={(e) => setRevokeTarget(e.target.value)}>
                        <option value="">选择联系人…</option>
                        {contacts.filter((c) => c.fingerprint).map((c) => (
                          <option key={c.id} value={c.id}>{c.name}</option>
                        ))}
                      </select>
                    </Field>
                    <Field label="原因">
                      <input className={inputCls + " w-40"} value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} placeholder="例如：离职" />
                    </Field>
                    <button
                      type="button"
                      className={secondaryBtnCls + " text-danger hover:bg-blush"}
                      disabled={!unlocked || !revokeTarget || !revokeReason.trim()}
                      onClick={() => setConfirmRevokeContact(true)}
                    >
                      吊销
                    </button>
                  </div>
                  {confirmRevokeContact && (
                    <ConfirmDialog
                      title={`吊销联系人「${revokeContactObj?.name ?? "该联系人"}」？`}
                      description={`吊销原因：${revokeReason.trim()}。吊销后会广播双签吊销声明并禁止向该联系人继续发送消息，此操作不可撤销。`}
                      action="吊销联系人"
                      onConfirm={async () => {
                        await revokeContact(Number(revokeTarget), revokeReason.trim());
                        setRevokeTarget("");
                        setRevokeReason("");
                      }}
                      onClose={() => setConfirmRevokeContact(false)}
                    />
                  )}
                </div>
              </Section>

              <Section title="媒体与文件传输">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl bg-linen px-3.5 py-2.5 text-[0.75rem] text-muted ring-1 ring-line">
                  <span>需要查看排队中、待导入、待补分片或可重试任务？</span>
                  <button
                    type="button"
                    className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
                    onClick={() => {
                      selectTab("devices");
                      if (isCompactViewport) setMobileInDetail(true);
                      requestAnimationFrame(() => {
                        const section = transferCenterRef.current;
                        section?.focus({ preventScroll: true });
                        section?.scrollIntoView?.({ behavior: preferredScrollBehavior(), block: "start" });
                      });
                    }}
                  >
                    <Icon name="inbox" size={14} />
                    打开离线与传输中心
                  </button>
                </div>
                <div className="protection-card space-y-3">
                  <Switch
                    label="发图本地智能压缩（WebP / 1920px）"
                    description="开启后发大图前先在本机转为轻量 WebP 节省中继配额与流量（自动跳过动图 GIF/APNG/动态 WebP、SVG 与不支持 WebP 时的透明图）；关闭后始终发送原图。"
                    checked={settings.compressImages !== false}
                    onChange={async (next) => {
                      try {
                        await setSetting("compressImages", next);
                        toast(next ? "已开启发图本地智能压缩" : "已切换为默认发送原图", "success");
                      } catch {
                        toast("未能保存图片压缩设置，请重试", "error");
                      }
                    }}
                  />
                  <div className="border-t border-line pt-3">
                    <Switch
                      label="使用中继加密大对象旁路（> 192 KiB）"
                      description="私人中继启用 R2/磁盘旁路时，对多片大文件走端到端加密直传，仅在离线队列占 1 条轻量签名清单以节省配额（需收发双方均已升级支持 PGB1；若与旧版客户端互通，关闭即可切回兼容分片）。"
                      checked={settings.useRelayBlobBypass !== false}
                      onChange={async (next) => {
                        try {
                          await setSetting("useRelayBlobBypass", next);
                          toast(next ? "已开启中继加密大对象旁路" : "已切回全量兼容分片模式", "success");
                        } catch {
                          toast("未能保存大对象旁路设置，请重试", "error");
                        }
                      }}
                    />
                  </div>
                </div>
              </Section>

              <Section title="离线密文传输参数">
                <div className="flex flex-wrap items-end gap-3">
                  <Field label="密文块大小（字节）" hint="可设置 64 到 8000 字节。块越小，需要传递的块数越多。">
                    <input
                      className={inputCls + " w-32 tabular-nums"}
                      inputMode="numeric"
                      readOnly={savingBlockSize}
                      aria-invalid={!validSize}
                      value={blockSizeDraft}
                      onChange={(e) => setBlockSizeDraft(e.target.value.replace(/\D/g, ""))}
                    />
                  </Field>
                  <button
                    type="button"
                    className={secondaryBtnCls}
                    disabled={savingBlockSize || !validSize || blockSize === settings.blockSize}
                    onClick={async () => {
                      setSavingBlockSize(true);
                      try {
                        await setSetting("blockSize", blockSize);
                        setBlockSizeDraft(String(blockSize));
                        toast(`密文块大小已设为 ${blockSize} 字节`, "success");
                      } catch {
                        toast("未能保存密文块大小，请重试", "error");
                      } finally {
                        setSavingBlockSize(false);
                      }
                    }}
                  >
                    {savingBlockSize && <Spinner />}
                    {savingBlockSize ? "保存中…" : "保存"}
                  </button>
                </div>
              </Section>
            </div>

            {/* 5. 版本与危险操作 */}
            <div
              role={isCompactViewport ? undefined : "tabpanel"}
              id={`${tabId}-panel-about`}
              aria-labelledby={isCompactViewport ? undefined : `${tabId}-tab-about`}
              hidden={activeTab !== "about"}
            >
              <Section title="版本与更新">
                <UpdatePanel />
              </Section>

              <Section title="危险区" danger>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className={secondaryBtnCls} onClick={lock} disabled={!unlocked}>
                    <Icon name="lock" size={15} />
                    立即锁定私钥
                  </button>
                  <button
                    type="button"
                    className={secondaryBtnCls + " text-danger hover:bg-blush"}
                    onClick={() => {
                      setSelfRevokeReason("");
                      setSelfRevoking(true);
                    }}
                  >
                    <Icon name="alert" size={15} />
                    吊销本身份
                  </button>
                  {selfRevoking && (
                    <ConfirmDialog
                      title="吊销当前身份？"
                      description="自吊销后将生成不可逆吊销声明，通知联系人不再信任当前身份公钥。请输入吊销原因后确认。"
                      action="确认自吊销"
                      confirmDisabled={!selfRevokeReason.trim()}
                      onConfirm={async () => {
                        await selfRevoke(selfRevokeReason.trim());
                        setSelfRevokeReason("");
                      }}
                      onClose={() => {
                        setSelfRevoking(false);
                        setSelfRevokeReason("");
                      }}
                    >
                      <div className="mt-3">
                        <Field label="自吊销原因">
                          <input
                            className={inputCls}
                            value={selfRevokeReason}
                            placeholder="例如：设备丢失或密钥可能泄露"
                            onChange={(e) => setSelfRevokeReason(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") e.preventDefault();
                            }}
                          />
                        </Field>
                      </div>
                    </ConfirmDialog>
                  )}
                  <button type="button" className={secondaryBtnCls + " text-danger hover:bg-blush"} onClick={() => setConfirmWipe(true)}>
                    <Icon name="trash" size={15} />
                    清空全部数据
                  </button>
                  {confirmWipe && (
                    <ConfirmDialog
                      title="清空这台设备上的全部数据？"
                      description="本机身份、私钥、联系人、房间和消息都会被删除。此操作无法撤销。若要保留身份，请先导出完整加密备份。"
                      action="清空数据"
                      onConfirm={wipeData}
                      onClose={() => setConfirmWipe(false)}
                    />
                  )}
                </div>
                <p className="mt-2 text-[0.75rem] text-muted">
                  清空将删除本机存储的身份、联系人、全部消息，不可恢复。
                </p>
              </Section>

              <div className="pt-2 text-center text-xs text-muted tabular-nums">
                密鸽 Pigeon v{APP_VERSION} · OpenPGP + 抗量子端到端加密 · 数据仅存本机
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
