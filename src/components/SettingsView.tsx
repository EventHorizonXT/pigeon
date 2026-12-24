// 设置页：身份信息、公钥导出、私钥备份、口令管理、锁定与数据保护、接收参数、危险区
import React, { useEffect, useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups } from "../lib/types";
import { Avatar, BackButton, ConfirmDialog, CopyButton, Field, Icon, Modal, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";
import { saveTextFile } from "../lib/platform";
import {
  captureActiveSessionGuard,
  exportIdentityPrivateKeyToPath,
  hasNativeCoreBridge,
  isUnlocked,
} from "../lib/pgp";
import { ALLOWED_FAILED_WIPE_LIMITS } from "../lib/wipeProtection";
import { APP_VERSION } from "../lib/updater";
import UpdatePanel from "./UpdatePanel";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="settings-section">
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export default function SettingsView() {
  const {
    identity, settings, setSetting, changePass, wipeData, toast, lock, unlocked,
    pqFpr, pqAnchor, myOrg, rotateKeys, selfRevoke, revokeContact, createOrg, issueCertTo, contacts, exportFullBackup,
    wipeProtection, setWipePassphrase, clearWipePassphrase, setFailedWipeLimit,
    deviceId, deviceName, relayStatus, relayDeviceSyncEnabled, relayDeviceCount, relayDevices,
    relayStaleBundleInfo,
    refreshRelayDevices, renameRelayDevice, revokeRelayDevice, requestHistorySync,
  } = useStore();
  const protection = wipeProtection ?? { hasWipePassphrase: false, failedWipeLimit: 0, failedUnlockCount: 0 };
  const safeDeviceName = deviceName ?? "";
  const safeRelayDevices = relayDevices ?? [];
  const [oldPass, setOldPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newPass2, setNewPass2] = useState("");
  const [passError, setPassError] = useState("");
  const [changingPass, setChangingPass] = useState(false);
  const [confirmRemovePass, setConfirmRemovePass] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [editingWipePass, setEditingWipePass] = useState(false);
  const [wipeMainPass, setWipeMainPass] = useState("");
  const [wipeNewPass, setWipeNewPass] = useState("");
  const [wipeNewPass2, setWipeNewPass2] = useState("");
  const [wipePassError, setWipePassError] = useState("");
  const [savingWipePass, setSavingWipePass] = useState(false);
  const [confirmClearWipePass, setConfirmClearWipePass] = useState(false);
  const [clearWipeMainPass, setClearWipeMainPass] = useState("");
  const [clearWipeError, setClearWipeError] = useState("");
  const [clearingWipePass, setClearingWipePass] = useState(false);
  const [failLimitDraft, setFailLimitDraft] = useState(String(protection.failedWipeLimit));
  const [failLimitMainPass, setFailLimitMainPass] = useState("");
  const [failLimitError, setFailLimitError] = useState("");
  const [savingFailLimit, setSavingFailLimit] = useState(false);
  const [blockSizeDraft, setBlockSizeDraft] = useState(String(settings.blockSize));
  const [savingBlockSize, setSavingBlockSize] = useState(false);
  const [confirmRotateMultiDevice, setConfirmRotateMultiDevice] = useState(false);
  const [deviceNameDraft, setDeviceNameDraft] = useState(safeDeviceName);
  const [savingDeviceName, setSavingDeviceName] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [revokeDeviceTarget, setRevokeDeviceTarget] = useState<{ deviceId: string; deviceName: string } | null>(null);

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
  const [orgName, setOrgName] = useState("");
  const [certTarget, setCertTarget] = useState("");
  const [certRole, setCertRole] = useState<"admin" | "member">("member");
  const [revokeTarget, setRevokeTarget] = useState("");
  const [revokeReason, setRevokeReason] = useState("");
  const [selfRevokeReason, setSelfRevokeReason] = useState("");
  const [selfRevoking, setSelfRevoking] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [backupPass, setBackupPass] = useState("");
  const [backupError, setBackupError] = useState("");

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
        toast("经典 PGP 私钥已导出（不含 PQ 身份锚），请妥善保管", "success");
        return;
      }
      const path = await saveTextFile(`${identity!.name}.PGP私钥.asc`, identity!.privateKey);
      if (path) toast("经典 PGP 私钥已导出（不含 PQ 身份锚），请妥善保管", "success");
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

  async function submitClearWipePassphrase() {
    setClearWipeError("");
    if (!clearWipeMainPass) return setClearWipeError("请输入当前访问口令");
    setClearingWipePass(true);
    try {
      await clearWipePassphrase(clearWipeMainPass);
      setConfirmClearWipePass(false);
      setClearWipeMainPass("");
    } catch (e) {
      setClearWipeError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setClearingWipePass(false);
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

  const securityBusy = changingPass || savingWipePass || clearingWipePass || savingFailLimit;
  const removePass = identity.hasPassphrase && !newPass && !newPass2;
  const canChangePass = !securityBusy && (identity.hasPassphrase ? !!oldPass : !!newPass);
  const blockSize = Number(blockSizeDraft);
  const validSize = Number.isInteger(blockSize) && blockSize >= 64 && blockSize <= 8000;
  const failLimitOptions = ALLOWED_FAILED_WIPE_LIMITS.includes(protection.failedWipeLimit as (typeof ALLOWED_FAILED_WIPE_LIMITS)[number])
    ? [...ALLOWED_FAILED_WIPE_LIMITS]
    : [...ALLOWED_FAILED_WIPE_LIMITS, protection.failedWipeLimit].sort((a, b) => a - b);

  return (
    <div className="flex h-full flex-col">
      <header className="page-heading">
        <BackButton always />
        <h1>设置</h1>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="settings-content">
          {/* 身份 */}
          <Section title="我的身份">
            <div className="flex flex-wrap items-center gap-4">
              <Avatar name={identity.name} size={52} />
              <div className="min-w-32 flex-1">
                <div className="text-[16px] font-semibold text-ink">{identity.name}</div>
                <div className="text-[13px] text-muted">{identity.email || "未设置邮箱"}</div>
              </div>
              <div className="text-right text-[12px] text-muted">
                <div>{identity.curve === "p256" ? "NIST P-256" : "Ed25519 + X25519"}</div>
                <div>{identity.hasPassphrase ? "私钥受口令保护" : "私钥未设口令"}</div>
              </div>
            </div>
            <div className="mt-3">
              <div className="mb-1 flex items-center justify-between">
                <span className="text-[13px] font-medium text-body">我的指纹</span>
                <CopyButton text={identity.fingerprint} label="复制" />
              </div>
              <div className="rounded-lg bg-linen px-3.5 py-2.5 font-mono text-[13px] leading-6 tracking-wide text-body ring-1 ring-line">
                {fingerprintGroups(identity.fingerprint)}
              </div>
            </div>
            {!identity.hasPassphrase && (
              <p className="mt-2 flex items-start gap-1.5 rounded-lg bg-peach px-3 py-2 text-[12px] leading-5 text-clay">
                <Icon name="alert" size={14} className="mt-0.5 shrink-0" />
                {hasNativeCoreBridge()
                  ? "当前私钥未设置解锁口令（新保存的本地密钥记录使用设备本地密钥封装存储，历史未迁移记录在重新保存或设置口令前仍按原格式读取）。建议在下方设置口令以提供独立解锁保护。"
                  : "当前私钥以明文保存在本机浏览器存储中。建议在下方设置口令加密保护。"}
              </p>
            )}
          </Section>

          {/* 密钥导出 */}
          <Section title="密钥交换与备份">
            <div className="flex flex-wrap gap-2">
              <div className="flex items-center gap-1 rounded-lg border border-line pr-1">
                <span className="px-2 text-[13px] text-body">我的公钥</span>
                <CopyButton text={identity.publicKey} label="复制" />
              </div>
              <button className={secondaryBtnCls} onClick={exportPublicKey}>
                <Icon name="download" size={15} />
                导出公钥
              </button>
              <button className={primaryBtnCls} aria-expanded={backingUp} onClick={() => { setBackingUp(!backingUp); setBackupPass(""); setBackupError(""); }} disabled={!unlocked}>
                <Icon name="shield" size={15} />
                导出完整加密备份
              </button>
              <button className={secondaryBtnCls} onClick={exportPrivateKey}>
                <Icon name="key" size={15} />
                仅导出 PGP 私钥（.asc）
              </button>
            </div>
            {backingUp && (
              <div className="mt-3 rounded-lg bg-linen p-3 ring-1 ring-line">
                <div className="flex flex-wrap items-end gap-2">
                  <Field label="完整备份加密口令（至少 6 位）" hint="将使用此口令独立封装整个备份，新设备恢复时仅需输入此备份口令">
                    <input
                      type="password"
                      className={inputCls + " w-60"}
                      value={backupPass}
                      onChange={(e) => setBackupPass(e.target.value)}
                    />
                  </Field>
                  <button className={primaryBtnCls} onClick={submitFullBackup} disabled={backupPass.length < 6}>
                    加密并导出
                  </button>
                  <button className={secondaryBtnCls} onClick={() => { setBackingUp(false); setBackupPass(""); setBackupError(""); }}>
                    取消
                  </button>
                </div>
                {backupError && <p className="mt-2 text-xs text-danger">{backupError}</p>}
              </div>
            )}
            <p className="mt-2 text-[12px] leading-5 text-muted">
              「完整加密备份」同时包含 OpenPGP 私钥、抗量子身份锚（ML-DSA/KEM）与组织证书，可在新设备无损恢复身份；仅导出 .asc 不含抗量子密钥环。
            </p>
          </Section>

          {/* 口令 */}
          <Section title="口令">
            <form className="flex flex-col gap-3 sm:flex-row sm:items-end" onChange={() => setPassError("")}
              onSubmit={(event) => { event.preventDefault(); if (canChangePass) void submitChangePass(); }}>
              <div className="flex-1 space-y-2">
                {identity.hasPassphrase && (
                  <Field label="当前口令">
                    <input type="password" autoComplete="current-password" readOnly={securityBusy} className={inputCls} value={oldPass} onChange={(e) => setOldPass(e.target.value)} />
                  </Field>
                )}
                <div className="flex gap-2">
                  <Field label="新口令（至少 6 位）">
                    <input type="password" autoComplete="new-password" readOnly={securityBusy} className={inputCls} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
                  </Field>
                  <Field label="确认新口令">
                    <input type="password" autoComplete="new-password" readOnly={securityBusy} className={inputCls} value={newPass2} onChange={(e) => setNewPass2(e.target.value)} />
                  </Field>
                </div>
              </div>
              <button type="submit" className={removePass ? "button secondary text-danger" : primaryBtnCls} disabled={!canChangePass}>
                {changingPass ? "保存中…" : removePass ? "移除口令" : identity.hasPassphrase ? "修改口令" : "设置口令"}
              </button>
            </form>
            {passError && <p role="alert" className="error mt-2">{passError}</p>}
            <p className="mt-2 text-[12px] text-muted">
              {identity.hasPassphrase && "如需移除保护，只填写当前口令。"}口令仅用于保护本机私钥。
            </p>
            {confirmRemovePass && (
              <ConfirmDialog
                title="移除私钥口令？"
                description={
                  hasNativeCoreBridge()
                    ? "移除口令后，本机将改用设备本地密钥封装保存私钥，启动密鸽时无需再输入口令，且已配置的备用重置口令与错误次数保护会同步关闭。"
                    : "私钥将以明文保存在本机浏览器存储中，启动密鸽时无需再输入口令，且已配置的备用重置口令与错误次数保护会同步关闭。"
                }
                action="确认移除"
                onConfirm={async () => { await changePass(oldPass, ""); setOldPass(""); }}
                onClose={() => setConfirmRemovePass(false)}
              />
            )}
          </Section>

          {/* 锁定与数据保护 */}
          <Section title="锁定与数据保护">
            <div className="space-y-3">
              {/* 备用抹除口令 */}
              <div className="protection-card">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-semibold text-ink">备用抹除口令</span>
                      <span
                        className={
                          protection.hasWipePassphrase
                            ? "rounded-full bg-sage px-2 py-0.5 text-[11px] font-medium text-safe"
                            : "rounded-full bg-linen px-2 py-0.5 text-[11px] font-medium text-muted"
                        }
                      >
                        {protection.hasWipePassphrase ? "已启用" : "未设置"}
                      </span>
                    </div>
                    <p className="mt-1 text-[12px] leading-5 text-muted">
                      在锁屏页输入此备用口令时，将立即不可逆地销毁本机私钥、全部消息、联系人与附件文件，且无法恢复。
                    </p>
                  </div>
                  {identity.hasPassphrase && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        className={secondaryBtnCls}
                        onClick={() => {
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
                          onClick={() => {
                            setClearWipeMainPass("");
                            setClearWipeError("");
                            setConfirmClearWipePass(true);
                          }}
                        >
                          关闭
                        </button>
                      )}
                    </div>
                  )}
                </div>

                {!identity.hasPassphrase && (
                  <p className="mt-2.5 rounded-lg bg-peach px-3 py-2 text-[12px] text-clay">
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
                    {wipePassError && <p role="alert" className="error">{wipePassError}</p>}
                    <div className="flex flex-wrap gap-2">
                      <button type="submit" className={primaryBtnCls} disabled={securityBusy || !wipeMainPass || wipeNewPass.length < 6}>
                        {savingWipePass ? "保存中…" : "保存备用抹除口令"}
                      </button>
                      <button type="button" className={secondaryBtnCls} disabled={securityBusy} onClick={() => setEditingWipePass(false)}>
                        取消
                      </button>
                    </div>
                  </form>
                )}

                {confirmClearWipePass && (
                  <Modal
                    title="关闭备用抹除口令？"
                    width={420}
                    dismissible={!clearingWipePass}
                    onClose={() => setConfirmClearWipePass(false)}
                  >
                    <form
                      className="space-y-4"
                      onSubmit={(event) => {
                        event.preventDefault();
                        if (!clearingWipePass) void submitClearWipePassphrase();
                      }}
                    >
                      <p className="prose-copy text-[14px]">
                        关闭后，锁屏页将不再响应原备用抹除口令。请输入当前访问口令确认。
                      </p>
                      <Field label="当前访问口令">
                        <input
                          type="password"
                          autoComplete="current-password"
                          className={inputCls}
                          readOnly={clearingWipePass}
                          value={clearWipeMainPass}
                          onChange={(e) => {
                            setClearWipeMainPass(e.target.value);
                            setClearWipeError("");
                          }}
                        />
                      </Field>
                      {clearWipeError && <p role="alert" className="error">{clearWipeError}</p>}
                      <div className="button-row">
                        <button type="button" className={secondaryBtnCls} disabled={clearingWipePass} onClick={() => setConfirmClearWipePass(false)}>
                          取消
                        </button>
                        <button type="submit" className="button destructive" disabled={clearingWipePass || !clearWipeMainPass}>
                          {clearingWipePass ? "处理中…" : "确认关闭"}
                        </button>
                      </div>
                    </form>
                  </Modal>
                )}
              </div>

              {/* 连续输错自动抹掉数据 */}
              <div className="protection-card">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-semibold text-ink">连续输错自动抹掉数据</span>
                      <span
                        className={
                          protection.failedWipeLimit > 0
                            ? "rounded-full bg-sage px-2 py-0.5 text-[11px] font-medium text-safe"
                            : "rounded-full bg-linen px-2 py-0.5 text-[11px] font-medium text-muted"
                        }
                      >
                        {protection.failedWipeLimit > 0 ? `连续 ${protection.failedWipeLimit} 次` : "关闭"}
                      </span>
                    </div>
                    <p className="mt-1 text-[12px] leading-5 text-muted">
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
                        <button type="submit" className={primaryBtnCls} disabled={securityBusy || !failLimitMainPass}>
                          {savingFailLimit ? "保存中…" : "保存"}
                        </button>
                      </>
                    )}
                  </form>
                )}
                {failLimitError && <p role="alert" className="error mt-2">{failLimitError}</p>}
              </div>

              {/* 自动锁定 */}
              <div className="protection-card">
                <div className="text-[14px] font-semibold text-ink">自动锁定</div>
                <p className="mt-1 text-[12px] leading-5 text-muted">
                  锁定后会立即清除内存中的解密密钥与会话视图，下次打开需重新输入访问口令。
                </p>
                <div className="mt-3 flex flex-wrap items-center gap-4">
                  <Field label="无操作自动锁定">
                    <select
                      className={inputCls + " w-40"}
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
                  <label className="mt-5 flex cursor-pointer items-center gap-2 text-[13px] text-body">
                    <input
                      type="checkbox"
                      disabled={!identity.hasPassphrase}
                      checked={!!settings.lockOnBlur}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        try {
                          await setSetting("lockOnBlur", next);
                          toast(next ? "已开启切换后台立即锁定" : "已关闭切换后台自动锁定", "success");
                        } catch {
                          toast("未能保存自动锁定设置，请重试", "error");
                        }
                      }}
                    />
                    切换至后台或最小化时立即锁定
                  </label>
                </div>
              </div>
            </div>
          </Section>

          {/* 接收参数 */}
          <Section title="传输参数">
            <div className="flex flex-wrap items-center gap-3">
              <Field label="密文块大小（字节）" hint="可设置 64 到 8000 字节。块越小，需要传递的块数越多。">
                <input
                  className={inputCls + " w-32"}
                  inputMode="numeric"
                  readOnly={savingBlockSize}
                  aria-invalid={!validSize}
                  value={blockSizeDraft}
                  onChange={(e) => setBlockSizeDraft(e.target.value.replace(/\D/g, ""))}
                />
              </Field>
              <button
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
                {savingBlockSize ? "保存中…" : "保存"}
              </button>
            </div>
          </Section>

          {/* 已连接设备与多端同步 */}
          <Section title="已连接设备与多端同步">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {relayStatus !== "online" ? (
                    <span className="rounded-full bg-linen px-2.5 py-0.5 text-[12px] font-medium text-muted">
                      未连接私人中继
                    </span>
                  ) : relayDeviceSyncEnabled ? (
                    <span className="rounded-full bg-sage px-2.5 py-0.5 text-[12px] font-medium text-safe">
                      已启用多端同步 · 共 {Math.max(relayDeviceCount ?? 0, safeRelayDevices.length)} 台设备
                    </span>
                  ) : (
                    <span className="rounded-full bg-peach px-2.5 py-0.5 text-[12px] font-medium text-clay">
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
                  <Icon name="refresh" size={14} />
                  {loadingDevices ? "刷新中…" : "刷新设备列表"}
                </button>
              </div>

              <div className="protection-card space-y-2">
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
                    {savingDeviceName ? "保存中…" : "保存名称"}
                  </button>
                </div>
                <label className="flex cursor-pointer items-center gap-2 pt-1 text-[13px] text-body">
                  <input
                    type="checkbox"
                    checked={settings.syncSmallImages !== false}
                    onChange={async (e) => {
                      const next = e.target.checked;
                      try {
                        await setSetting("syncSmallImages", next);
                        toast(next ? "已开启多端同步 ≤ 2 MB 图片" : "已关闭多端同步小图（仅同步占位元数据）", "success");
                      } catch {
                        toast("未能保存图片同步设置，请重试", "error");
                      }
                    }}
                  />
                  多端同步 ≤ 2 MB 图片（关闭后其他设备仅显示附件占位卡片）
                </label>
              </div>

              {relayStatus === "online" && relayDeviceSyncEnabled && (
                <div className="space-y-2">
                  {safeRelayDevices.length === 0 ? (
                    <p className="rounded-lg bg-linen px-3 py-2 text-[12px] text-muted ring-1 ring-line">
                      {loadingDevices ? "正在加载已连接设备…" : "暂未获取到设备列表，请点击「刷新设备列表」。"}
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
                          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-paper px-3.5 py-2.5"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-[14px] font-medium text-ink">{label}</span>
                              {dev.isCurrent && (
                                <span className="rounded-full bg-sage px-2 py-0.5 text-[11px] font-medium text-safe">
                                  本机
                                </span>
                              )}
                              <span
                                className={
                                  dev.online
                                    ? "rounded-full bg-sage px-2 py-0.5 text-[11px] font-medium text-safe"
                                    : "rounded-full bg-linen px-2 py-0.5 text-[11px] font-medium text-muted"
                                }
                              >
                                {dev.online ? "在线" : "离线"}
                              </span>
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted">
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

          <Section title="版本与更新">
            <UpdatePanel />
          </Section>

          {/* 密钥与信任 v2（抗量子） */}
          <Section title="密钥与信任">
            <p className="hint mb-3">抗量子混合加密 X25519 + ML-KEM-768，双签名 Ed25519 + ML-DSA-65</p>
            {relayStaleBundleInfo && (
              <div
                className="mb-3 rounded-lg bg-peach px-3 py-2 text-[13px] text-clay ring-1 ring-line"
                role="status"
                data-testid="stale-bundle-guidance"
              >
                检测到私人中继已保存更新代次的抗量子密钥束（中继代次 #{relayStaleBundleInfo.serverGen}，本机代次 #{relayStaleBundleInfo.localGen}）。本机已保留中继最新密钥束而不覆盖；请从已轮换密钥的设备导出最新完整加密身份备份并在本机重新导入，以免无法解密使用新封装钥发来的消息。
              </div>
            )}
            {identity!.revokedAt ? (
              <div className="mb-3 rounded-lg bg-blush px-3 py-2 text-[13px] text-danger">
                本身份已于 {new Date(identity!.revokedAt).toLocaleString("zh-CN")} 吊销，所有发送功能已禁用。
              </div>
            ) : null}
            <div className="mb-3 space-y-2.5">
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="text-[13px] font-medium text-body">稳定抗量子身份锚 pqAnchor（用于安全码 v2，预钥轮换不变）</span>
                  <CopyButton text={pqAnchor ?? ""} label="复制" />
                </div>
                <div className="break-all rounded-lg bg-linen px-3.5 py-2.5 font-mono text-[12px] leading-5 tracking-wide text-body ring-1 ring-line">
                  {pqAnchor ?? "尚未生成（解锁后自动生成）"}
                </div>
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="text-[12px] font-medium text-muted">当前封装代次指纹 pqFpr</span>
                  <CopyButton text={pqFpr ?? ""} label="复制" />
                </div>
                <div className="break-all rounded-lg bg-linen px-3.5 py-2 font-mono text-[11px] leading-5 tracking-wide text-muted ring-1 ring-line">
                  {pqFpr ?? "尚未生成"}
                </div>
              </div>
              <p className="mt-1.5 text-[12px] leading-5 text-muted">
                封装预钥可随时滚动（旧钥保留 14 天解密宽限期）并自动推送到在线房间；长期身份锚 pqAnchor 保持不变，已核验安全码不会失效。
                {(relayStatus !== "online" || relayDeviceCount <= 0) &&
                  " 如本身份同时登录在多台设备上，滚动封装钥后需在本机重新导出完整加密身份备份并导入其他设备，否则其他设备在宽限期后将无法解密使用新封装钥加密的消息。"}
              </p>
            </div>
            <button
              className={secondaryBtnCls}
              onClick={() => {
                if (relayDeviceCount > 1) {
                  setConfirmRotateMultiDevice(true);
                } else {
                  rotateKeys().catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"));
                }
              }}
              disabled={!unlocked}
            >
              <Icon name="key" size={15} />
              立即滚动封装钥
            </button>
            {confirmRotateMultiDevice && (
              <ConfirmDialog
                title="确认在多设备环境下滚动封装钥？"
                description={`当前账号在私人中继上已登记 ${relayDeviceCount} 台设备。滚动封装钥会发布新的公开封装钥，但其他设备不会自动获得新的封装私钥。一旦联系人开始使用新密钥加密，其他设备将无法解密新消息，直到你在本机导出更新后的完整加密身份备份并在这些设备上重新导入（本机旧封装钥会保留 14 天宽限期用于解密过渡消息）。`}
                action="继续滚动"
                onConfirm={async () => {
                  await rotateKeys().catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"));
                }}
                onClose={() => setConfirmRotateMultiDevice(false)}
              />
            )}

            {/* 组织与信任链 */}
            <div className="mt-5 border-t border-line pt-4">
              <div className="mb-2 flex items-center gap-2">
                <span className="text-[13px] font-semibold text-ink">组织与信任链（上下级）</span>
                {myOrg && (
                  <span className="rounded-full bg-sage px-2 py-0.5 text-[11px] font-medium text-safe">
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
                    className={secondaryBtnCls}
                    disabled={!unlocked || !orgName.trim()}
                    onClick={() => createOrg(orgName).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                  >
                    建立组织（自签 root）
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
                    className={secondaryBtnCls}
                    disabled={!unlocked || !certTarget}
                    onClick={() => issueCertTo(Number(certTarget), certRole).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                  >
                    签发
                  </button>
                </div>
              )}
              <p className="mt-2 text-[12px] leading-5 text-muted">
                证书链从 root 到 admin 再到 member，均由 Ed25519 和 ML-DSA 双签绑定。链上密钥替换若无上级签名即验证失败，可防御中间人替换公钥。同级之间请当面比对安全码。
              </p>
            </div>

            {/* 吊销他人 */}
            <div className="mt-5 border-t border-line pt-4">
              <span className="mb-2 block text-[13px] font-semibold text-ink">吊销联系人（需 root / admin）</span>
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
                  className={secondaryBtnCls + " text-danger hover:bg-blush"}
                  disabled={!unlocked || !revokeTarget || !revokeReason.trim()}
                  onClick={() => revokeContact(Number(revokeTarget), revokeReason).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                >
                  吊销
                </button>
              </div>
            </div>
          </Section>

          {/* 危险区 */}
          <Section title="危险区">
            <div className="flex flex-wrap gap-2">
              <button className={secondaryBtnCls} onClick={lock} disabled={!unlocked}>
                <Icon name="lock" size={15} />
                立即锁定私钥
              </button>
              {selfRevoking ? (
                <div className="flex flex-wrap items-end gap-2">
                  <Field label="自吊销原因">
                    <input className={inputCls + " w-48"} value={selfRevokeReason} onChange={(e) => setSelfRevokeReason(e.target.value)} />
                  </Field>
                  <button
                    className="button destructive"
                    disabled={!selfRevokeReason.trim()}
                    onClick={() => selfRevoke(selfRevokeReason).catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
                  >
                    确认自吊销
                  </button>
                  <button className={secondaryBtnCls} onClick={() => setSelfRevoking(false)}>取消</button>
                </div>
              ) : (
                <button className={secondaryBtnCls + " text-danger hover:bg-blush"} onClick={() => setSelfRevoking(true)}>
                  <Icon name="alert" size={15} />
                  吊销本身份
                </button>
              )}
              <button className={secondaryBtnCls + " text-danger hover:bg-blush"} onClick={() => setConfirmWipe(true)}>
                <Icon name="trash" size={15} />
                清空全部数据
              </button>
              {confirmWipe && (
                <ConfirmDialog
                  title="清空这台设备上的全部数据？"
                  description="本机身份、私钥、联系人、房间和消息都会被删除。此操作无法撤销。若要保留身份，请先导出完整加密备份。"
                  action="确认清空"
                  onConfirm={wipeData}
                  onClose={() => setConfirmWipe(false)}
                />
              )}
            </div>
            <p className="mt-2 text-[12px] text-muted">
              清空将删除本机存储的身份、联系人、全部消息，不可恢复。
            </p>
          </Section>

          <div className="pb-4 text-center text-xs text-muted">
            密鸽 Pigeon v{APP_VERSION} · OpenPGP + 抗量子端到端加密 · 数据仅存本机
          </div>
        </div>
      </div>
    </div>
  );
}
