import PassphraseStrength from "./PassphraseStrength";
// 首次启动引导：创建身份（强制访问口令 + 可选数据保护）或导入已有私钥/完整备份（支持选文件）
import React, { useEffect, useRef, useState } from "react";
import { useStore } from "../lib/store";
import { Field, Icon, PigeonIcon, Spinner, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";
import { DEFAULT_FAILED_WIPE_LIMIT } from "../lib/wipeProtection";
import * as pgp from "../lib/pgp";
import type { CurveId } from "../lib/pgp";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";
import {
  MIGRATION_EXPORT_SCOPE,
  clearMigrationHandoff,
  setMigrationHandoff,
} from "../lib/migrationChecklist";

const MAX_KEY_FILE_BYTES = 5 * 1024 * 1024;

export default function Onboarding() {
  const {
    createIdentity,
    importIdentityFlow,
    importFullBackup,
    setView,
    profiles = [],
    activeProfileId = "default",
    switchProfile,
  } = useStore();
  const [mode, setMode] = useState<"create" | "import">("create");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [switchMenuOpen, setSwitchMenuOpen] = useState(false);
  const switchMenuWrapRef = useRef<HTMLDivElement>(null);
  const switchMenuRef = useRef<HTMLDivElement>(null);
  const switchTriggerRef = useRef<HTMLButtonElement>(null);
  const otherProfiles = profiles.filter((p) => p.id !== activeProfileId);

  useEffect(() => {
    // 每次进入引导页时清除残留的导入交接标记，避免跨身份串显
    clearMigrationHandoff();
  }, []);

  useEffect(() => {
    if (!switchMenuOpen) return;
    requestAnimationFrame(() => {
      switchMenuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus();
    });
    const onPointerDown = (e: PointerEvent) => {
      if (switchMenuWrapRef.current && !switchMenuWrapRef.current.contains(e.target as Node)) {
        setSwitchMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSwitchMenuOpen(false);
        switchTriggerRef.current?.focus();
      }
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [switchMenuOpen]);

  function handleSwitchMenuKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    const items = Array.from(
      switchMenuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? [],
    );
    if (!items.length) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      items[0]?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      items[items.length - 1]?.focus();
    }
  }
  useBackHandler(mode === "import" || busy, () => {
    if (!busy && mode === "import") {
      setMode("create");
      setError("");
    }
  }, { priority: BACK_PRIORITY.ONBOARDING, dismissible: !busy });

  // 创建
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [passphrase2, setPassphrase2] = useState("");
  const [curve, setCurve] = useState<CurveId>("curve25519");
  const [wipePass, setWipePass] = useState("");
  const [wipePass2, setWipePass2] = useState("");
  const [wipeRiskAccepted, setWipeRiskAccepted] = useState(false);
  const [autoWipeOnFailures, setAutoWipeOnFailures] = useState(false);

  // 导入
  const [armored, setArmored] = useState("");
  const [importPass, setImportPass] = useState("");
  const [legacyPgpPass, setLegacyPgpPass] = useState("");
  const [newLocalPass, setNewLocalPass] = useState("");
  const [confirmNoPassImport, setConfirmNoPassImport] = useState(false);
  const [importedFileName, setImportedFileName] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const readSeqRef = useRef(0);

  async function submitCreate() {
    if (!name.trim()) return setError("请输入昵称");
    if (passphrase.length < 6) return setError("访问口令至少需要 6 位字符");
    if (passphrase !== passphrase2) return setError("两次输入的访问口令不一致");
    if (wipePass || wipePass2) {
      if (wipePass.length < 6) return setError("备用抹除口令至少需要 6 位字符");
      if (wipePass !== wipePass2) return setError("两次输入的备用抹除口令不一致");
      if (wipePass === passphrase) return setError("备用抹除口令不能与访问口令相同");
      if (!wipeRiskAccepted) return setError("请先勾选确认备用抹除口令的永久销毁风险");
    }
    setBusy(true);
    setError("");
    try {
      await createIdentity({
        name: name.trim(),
        email: email.trim(),
        passphrase,
        curve,
        wipePassphrase: wipePass || undefined,
        failedWipeLimit: autoWipeOnFailures ? DEFAULT_FAILED_WIPE_LIMIT : 0,
      });
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  async function submitImport() {
    const trimmed = armored.trim();
    const isFullBackup = trimmed.startsWith("{") && trimmed.includes("pigeon-full-backup");
    if (!isFullBackup && !trimmed.includes("PRIVATE KEY")) {
      return setError("请选择或粘贴完整加密备份 JSON 或 PGP 私钥（BEGIN PGP PRIVATE KEY BLOCK）");
    }
    if (!isFullBackup && newLocalPass && newLocalPass.length < 6) {
      return setError("新本机访问口令至少需要 6 位字符");
    }
    if (!isFullBackup && !importPass && !newLocalPass && !confirmNoPassImport) {
      return setError("请设置至少 6 位的本机访问口令，或勾选确认无口令导入风险");
    }
    setBusy(true);
    setError("");
    try {
      if (isFullBackup) {
        await importFullBackup(trimmed, importPass, legacyPgpPass || undefined);
      } else {
        await importIdentityFlow(trimmed, importPass, newLocalPass || undefined);
      }
      // 纯内存态标记本次导入类型并直接定位设置页「设备与多端同步」，不持久化任何身份标识
      setMigrationHandoff(isFullBackup ? "full_backup" : "pgp_private_key");
      setView?.({ type: "settings" });
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("pigeon:settings-tab", { detail: "devices" }));
      }
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  async function onPickImportFile(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    // P2-05: 无论是否超大文件均先递增序号，阻断较早的慢速文件读取回写覆盖当前状态
    const seq = ++readSeqRef.current;
    if (file.size > MAX_KEY_FILE_BYTES) {
      setError("所选密钥或备份文件超过 5 MiB 上限，请确认选择了正确的文件");
      return;
    }
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      if (seq !== readSeqRef.current) return;
      const decoded = new TextDecoder("utf-8", { fatal: false }).decode(buf);
      const looksText =
        decoded.trimStart().startsWith("{") || decoded.includes("BEGIN PGP PRIVATE KEY BLOCK");
      const content = looksText ? decoded : await pgp.binaryPrivateKeyToArmored(buf);
      if (seq !== readSeqRef.current) return;
      setArmored(content);
      setImportedFileName(file.name);
      setError("");
    } catch {
      if (seq !== readSeqRef.current) return;
      setError("无法读取或解析所选密钥文件（支持 JSON 备份、ASCII .asc 或二进制 .pgp 私钥）");
    }
  }

  async function handleBackToExistingProfile(targetId?: string) {
    if (!switchProfile || busy) return;
    if (!targetId && otherProfiles.length > 1) {
      setSwitchMenuOpen((v) => !v);
      return;
    }
    const chosen = targetId ?? otherProfiles[0]?.id;
    if (!chosen) return;
    setBusy(true);
    setError("");
    try {
      await switchProfile(chosen);
      setSwitchMenuOpen(false);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="onboarding">
      {otherProfiles.length > 0 && typeof switchProfile === "function" && (
        <div className="onboarding-topbar">
          <div className="relative" ref={switchMenuWrapRef}>
            <button
              ref={switchTriggerRef}
              type="button"
              className="button secondary text-[0.8125rem]"
              data-testid="onboarding-switch-profile-btn"
              aria-haspopup={otherProfiles.length > 1 ? "menu" : undefined}
              aria-expanded={otherProfiles.length > 1 ? switchMenuOpen : undefined}
              disabled={busy}
              onClick={() => void handleBackToExistingProfile()}
            >
              <Icon name="arrowLeft" size={14} />
              <span>返回切换已有身份</span>
              {otherProfiles.length > 1 && <Icon name={switchMenuOpen ? "chevronUp" : "chevronDown"} size={14} />}
            </button>
            {switchMenuOpen && otherProfiles.length > 1 && (
              <div
                ref={switchMenuRef}
                className="profile-switcher-card onboarding-switch-popover"
                role="menu"
                aria-label="已有身份槽位列表"
                onKeyDown={handleSwitchMenuKeyDown}
              >
                <div className="profile-switcher-items">
                  {otherProfiles.map((p, idx) => {
                    const slotIndex = profiles.findIndex((item) => item.id === p.id);
                    const slotNum = slotIndex >= 0 ? slotIndex + 1 : idx + 1;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        role="menuitem"
                        className="profile-switcher-item"
                        data-testid={`onboarding-profile-option-${p.id}`}
                        disabled={busy}
                        onClick={() => void handleBackToExistingProfile(p.id)}
                      >
                        <Icon name="user" size={15} className="shrink-0 text-muted" />
                        <span className="min-w-0 flex-1 truncate text-left text-[0.875rem] font-medium text-ink">
                          身份 {slotNum}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
      <div className="onboarding-content">
        <header>
          <PigeonIcon />
          <h1>密鸽 Pigeon</h1>
          <p className="prose-copy mt-3">加入加密房间，或离线交换密文。<br />私钥仅保存在这台设备上。</p>
        </header>
        <div className="min-w-0">
          <div className="tabs mb-5" role="group" aria-label="身份设置方式">
            {(["create", "import"] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                disabled={busy}
                onClick={() => {
                  setMode(m);
                  setError("");
                }}
              >
                {m === "create" ? "创建新身份" : "导入已有身份"}
              </button>
            ))}
          </div>

          <form
            key={mode}
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy) void (mode === "create" ? submitCreate() : submitImport());
            }}
            onChange={(event) => {
              // P2-05: 忽略来自文件选择器的冒泡 change 事件，避免刚设置的 5 MiB 超限错误被立即清空
              if ((event.target as HTMLInputElement | null)?.type === "file") return;
              setError("");
            }}
          >
            <fieldset className="flex min-w-0 flex-col gap-4" disabled={busy}>
              {mode === "create" ? (
                <>
                  <Field label="昵称">
                    <input required autoComplete="nickname" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="你的名字" />
                  </Field>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="访问口令（至少 6 位）">
                      <input
                        required
                        minLength={6}
                        type="password"
                        autoComplete="new-password"
                        className={inputCls}
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        placeholder="设置解锁口令"
                      />
                    </Field>
                    <Field label="确认访问口令">
                      <input
                        required
                        minLength={6}
                        type="password"
                        autoComplete="new-password"
                        className={inputCls}
                        value={passphrase2}
                        onChange={(e) => setPassphrase2(e.target.value)}
                        placeholder="再次输入口令"
                      />
                    </Field>
                  </div>
                  <PassphraseStrength value={passphrase} />
                  <p className="hint -mt-2">每次打开密鸽都需要输入访问口令，解锁前不会加载本机记录与会话。</p>
                  {passphrase.length > 0 && passphrase.length < 6 && (
                    <p className="error -mt-2">请设置至少 6 位字符的访问口令（当前 {passphrase.length} 位）</p>
                  )}
                  {passphrase2.length > 0 && passphrase !== passphrase2 && (
                    <p className="error -mt-2">两次输入的访问口令不一致</p>
                  )}
                  <details className="deploy-details rounded-xl border border-line bg-linen/60 px-3.5 py-2.5">
                    <summary>高级安全选项（默认已采用抗量子混合加密）</summary>
                    <div className="mt-3 flex flex-col gap-3">
                      <p className="hint">默认设置可降低今天的密文在未来被量子计算机解开的风险。一般无需调整。</p>
                      <Field label="邮箱（可选，仅用于标识密钥）">
                        <input type="email" autoComplete="email" className={inputCls} value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
                      </Field>
                      <Field label="椭圆曲线" hint="默认 Curve25519，绝大多数场景无需修改">
                        <select className={inputCls} value={curve} onChange={(e) => setCurve(e.target.value as CurveId)}>
                          <option value="curve25519">Curve25519（推荐）</option>
                          <option value="p256">NIST P-256（兼容性更好）</option>
                        </select>
                      </Field>
                      <p className="hint">
                        访问口令用于解锁。备用抹除口令仅供紧急销毁数据，不能用来找回访问口令。在锁屏页输入此备用口令时，将立即不可逆地销毁本机私钥、全部消息、联系人与附件文件，且无法恢复。
                      </p>
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <Field label="备用抹除口令（可选）">
                          <input
                            type="password"
                            autoComplete="off"
                            className={inputCls}
                            value={wipePass}
                            onChange={(e) => {
                              setWipePass(e.target.value);
                              if (!e.target.value && !wipePass2) setWipeRiskAccepted(false);
                            }}
                            placeholder="至少 6 位，勿与主口令相同"
                          />
                        </Field>
                        <Field label="确认备用抹除口令">
                          <input
                            type="password"
                            autoComplete="off"
                            className={inputCls}
                            value={wipePass2}
                            onChange={(e) => {
                              setWipePass2(e.target.value);
                              if (!wipePass && !e.target.value) setWipeRiskAccepted(false);
                            }}
                            placeholder="再次输入备用口令"
                          />
                        </Field>
                      </div>
                      {(wipePass || wipePass2) && (
                        <label className="confirm-checkbox-row flex items-center gap-2 text-sm text-danger">
                          <input
                            type="checkbox"
                            checked={wipeRiskAccepted}
                            disabled={busy}
                            onChange={(e) => setWipeRiskAccepted(e.target.checked)}
                          />
                          我已了解，输入备用抹除口令会永久销毁本机数据
                        </label>
                      )}
                      <label className="touch-target-row flex cursor-pointer items-center gap-2 text-[13px] text-body">
                        <input
                          type="checkbox"
                          checked={autoWipeOnFailures}
                          onChange={(e) => setAutoWipeOnFailures(e.target.checked)}
                        />
                        连续输错 {DEFAULT_FAILED_WIPE_LIMIT} 次访问口令时自动抹掉本机数据
                      </label>
                    </div>
                  </details>
                </>
              ) : (
                <>
                  <div>
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                      <label className="field-label mb-0" htmlFor="onboarding-import-key">完整加密备份或 PGP 私钥</label>
                      <button
                        type="button"
                        className={secondaryBtnCls + " min-h-8 px-2.5 py-1 text-xs"}
                        onClick={() => fileInputRef.current?.click()}
                      >
                        <Icon name="upload" size={14} />选择本地文件
                      </button>
                      <input
                        ref={fileInputRef}
                        type="file"
                        hidden
                        aria-label="选择密钥或备份文件"
                        accept=".json,.asc,.txt,.key,.pgp"
                        onChange={onPickImportFile}
                      />
                    </div>
                    {importedFileName && (
                      <p className="mb-1.5 flex items-center gap-1.5 text-xs text-safe">
                        <Icon name="check" size={13} />已载入文件：{importedFileName}
                      </p>
                    )}
                    <textarea
                      id="onboarding-import-key"
                      required
                      autoComplete="off"
                      spellCheck={false}
                      className={inputCls + " h-32 resize-none font-mono text-xs"}
                      value={armored}
                      onChange={(e) => {
                        readSeqRef.current += 1;
                        setArmored(e.target.value);
                        setImportedFileName("");
                      }}
                      placeholder="选择本地 .pigeon.json / .asc 文件，或直接粘贴内容…"
                    />
                    <p className="hint mt-1.5">密鸽的 JSON 完整备份包含抗量子密钥。仅导入 PGP 私钥（.asc / .pgp）会生成新的抗量子密钥，无法与原旧机同步历史记录。</p>
                    <div
                      className="mt-2.5 space-y-1 rounded-xl border border-line bg-linen/60 px-3 py-2 text-xs leading-5 text-body"
                      data-testid="onboarding-import-scope"
                    >
                      <div className="font-medium text-ink">导入范围与下一步</div>
                      {(() => {
                        const trimmedImport = armored.trim();
                        const isJsonBackup = trimmedImport.startsWith("{") && trimmedImport.includes("pigeon-full-backup");
                        const isPgpKeyOnly = Boolean(trimmedImport) && !isJsonBackup;
                        return (
                          <>
                            {MIGRATION_EXPORT_SCOPE.map((item) => {
                              const desc = isJsonBackup
                                ? item.includedInFullBackup
                                : isPgpKeyOnly
                                  ? item.includedInPgpKeyOnly
                                  : item.id === "identity"
                                    ? "完整备份含抗量子身份锚；仅 PGP 私钥（.asc / .pgp）会生成新抗量子密钥，无法与原旧机同步历史"
                                    : item.includedInFullBackup;
                              return (
                                <div key={item.id} className="text-muted">
                                  <span className="font-medium text-ink">{item.label}：</span>
                                  {desc}
                                </div>
                              );
                            })}
                            <div className="text-muted">
                              {isPgpKeyOnly
                                ? "仅导入经典 PGP 私钥（.asc / .pgp）不兼容原旧机历史同步；如需从旧机迁移聊天记录，请导出并导入同一套完整加密身份备份（.pigeon.json）。"
                                : "导入完整加密备份后将自动进入「设置 → 设备与多端同步」，若旧机离线可待上线后再同步；仅导入 .asc / .pgp 私钥无法从原旧机同步历史，需使用同一套完整加密身份备份。"}
                            </div>
                          </>
                        );
                      })()}
                    </div>
                  </div>
                  <Field label="备份 / 私钥口令" hint="若为新版完整加密备份，仅输入此备份口令即可直接恢复">
                    <input
                      type="password"
                      autoComplete="current-password"
                      className={inputCls}
                      value={importPass}
                      onChange={(e) => setImportPass(e.target.value)}
                    />
                  </Field>
                  {armored.trim().startsWith("{") && armored.includes("pigeon-full-backup") ? (
                    <details className="deploy-details rounded-xl border border-line bg-linen/60 px-3.5 py-2">
                      <summary>旧版备份兼容选项（原身份口令与备份口令不同时展开）</summary>
                      <div className="mt-2.5">
                        <Field label="原身份私钥口令（可选）" hint="仅恢复早期版本中主口令与备份口令不一致的备份时填写">
                          <input
                            type="password"
                            autoComplete="off"
                            className={inputCls}
                            value={legacyPgpPass}
                            onChange={(e) => setLegacyPgpPass(e.target.value)}
                          />
                        </Field>
                      </div>
                    </details>
                  ) : (
                    <>
                      <Field
                        label="设置新的本机访问口令（推荐，至少 6 位）"
                        hint="导入无口令或需改密的 PGP 私钥时，可单独指定本机锁屏口令；留空则沿用上方私钥口令"
                      >
                        <input
                          type="password"
                          autoComplete="new-password"
                          className={inputCls}
                          value={newLocalPass}
                          onChange={(e) => setNewLocalPass(e.target.value)}
                          placeholder="留空则沿用原私钥口令"
                        />
                      </Field>
                      {newLocalPass && <PassphraseStrength value={newLocalPass} />}
                      {!importPass && !newLocalPass && (
                        <label className="flex cursor-pointer items-start gap-2 rounded-xl border border-line bg-linen/60 px-3 py-2 text-xs text-body">
                          <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={confirmNoPassImport}
                            onChange={(e) => setConfirmNoPassImport(e.target.checked)}
                          />
                          <span>我已知晓导入无口令私钥将在启动时自动解锁，本机不启用锁屏门禁（建议在上方设置本机访问口令）</span>
                        </label>
                      )}
                    </>
                  )}
                </>
              )}
              {error && <p role="alert" className="error">{error}</p>}
              <button type="submit" className={primaryBtnCls} disabled={busy}>
                {busy && <Spinner />}
                {mode === "create" ? (busy ? "正在生成密钥…" : "创建身份") : (busy ? "正在导入…" : "导入身份")}
              </button>
            </fieldset>
          </form>
        </div>
      </div>
    </main>
  );
}
