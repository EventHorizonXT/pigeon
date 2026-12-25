// 安全锁屏门禁页：解锁前零敏感元数据泄露（单身份不显示身份胶囊，多身份仅展示匿名槽位编号，不展示真实昵称、头像或指纹片段）
import React, { useRef, useState } from "react";
import { useStore } from "../lib/store";
import { Icon, PigeonIcon, Spinner } from "./common";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";

export default function UnlockModal() {
  const {
    gateHasPassphrase,
    unlock,
    profiles = [],
    activeProfileId = "default",
    switchProfile,
    createProfile,
  } = useStore();
  const [pass, setPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [switchingId, setSwitchingId] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useBackHandler(busy || switchingId !== null, () => {}, { priority: BACK_PRIORITY.ONBOARDING, dismissible: false });
  useBackHandler(switcherOpen && !busy && !switchingId, () => setSwitcherOpen(false), {
    priority: BACK_PRIORITY.DRAWER,
  });

  const needsPassphrase = gateHasPassphrase !== false;
  const activeProfileIndex = profiles.findIndex((p) => p.id === activeProfileId);
  const activeSlotNumber = activeProfileIndex >= 0 ? activeProfileIndex + 1 : 1;
  const hasMultipleProfiles = profiles.length > 1;
  const canSwitchProfiles = typeof switchProfile === "function" && typeof createProfile === "function";

  async function submit() {
    if (busy || switchingId || (needsPassphrase && !pass)) return;
    setBusy(true);
    setError("");
    try {
      await unlock(pass);
      setPass("");
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
      setPass("");
    } finally {
      setBusy(false);
    }
  }

  async function handleSelectProfile(targetId: string) {
    if (!switchProfile || busy || switchingId) return;
    if (targetId === activeProfileId) {
      setSwitcherOpen(false);
      return;
    }
    setSwitchingId(targetId);
    setError("");
    setPass("");
    try {
      await switchProfile(targetId);
      setSwitcherOpen(false);
      requestAnimationFrame(() => inputRef.current?.focus());
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setSwitchingId(null);
    }
  }

  async function handleCreateProfile() {
    if (!createProfile || busy || switchingId) return;
    setSwitchingId("__new__");
    setError("");
    setPass("");
    try {
      await createProfile();
      setSwitcherOpen(false);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setSwitchingId(null);
    }
  }

  return (
    <main className="landing" aria-label="密鸽安全锁屏">
      <form className="unlock-content" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
        <PigeonIcon />
        <h1 className="mt-2 text-2xl font-semibold text-ink">密鸽已锁定</h1>
        {hasMultipleProfiles && canSwitchProfiles && (
          <div className="unlock-profile-pill" data-testid="unlock-active-profile">
            <Icon name="user" size={14} className="shrink-0 text-muted" />
            <span className="truncate font-medium text-ink">身份 {activeSlotNumber}</span>
          </div>
        )}
        <p className="prose-copy mb-6 mt-2">
          {needsPassphrase
            ? "请输入访问口令以解锁本机密钥与会话。"
            : "当前身份尚未设置访问口令，解锁后建议前往设置开启锁屏保护。"}
        </p>
        {needsPassphrase && (
          <div className="password-wrap">
            <input
              ref={inputRef}
              type={showPass ? "text" : "password"}
              className="input pr-12"
              placeholder="输入访问口令"
              aria-label="访问口令"
              autoFocus
              autoComplete="current-password"
              readOnly={busy || switchingId !== null}
              value={pass}
              onChange={(event) => {
                setPass(event.target.value);
                if (error) setError("");
              }}
              required
            />
            <button
              type="button"
              className="password-toggle"
              aria-label={showPass ? "隐藏口令" : "显示口令"}
              aria-pressed={showPass}
              onClick={() => setShowPass((v) => !v)}
            >
              <Icon name={showPass ? "eyeOff" : "eye"} size={17} />
            </button>
          </div>
        )}
        {error && <p className="error mt-2.5 text-left" role="alert">{error}</p>}
        <button
          type="submit"
          className="button primary mt-4 w-full"
          disabled={busy || switchingId !== null || (needsPassphrase && !pass)}
        >
          {busy ? <Spinner /> : <Icon name="unlock" size={16} />}
          {busy ? "正在验证…" : "解锁"}
        </button>

        {canSwitchProfiles && (
          <div className="mt-4">
            <button
              type="button"
              className="profile-switch-link"
              data-testid="unlock-switch-profile-btn"
              aria-expanded={switcherOpen}
              disabled={busy || switchingId !== null}
              onClick={() => setSwitcherOpen((v) => !v)}
            >
              <Icon name="users" size={14} />
              <span>切换身份</span>
              <Icon name={switcherOpen ? "chevronUp" : "chevronDown"} size={14} />
            </button>

            {switcherOpen && (
              <div className="profile-switcher-card" role="region" aria-label="本机身份槽位列表" data-testid="unlock-profile-list">
                <div className="profile-switcher-items">
                  {profiles.map((p, idx) => {
                    const isActive = p.id === activeProfileId;
                    const isBusyRow = switchingId === p.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        className="profile-switcher-item"
                        data-active={isActive ? "true" : undefined}
                        data-testid={`unlock-profile-option-${p.id}`}
                        disabled={busy || switchingId !== null}
                        onClick={() => void handleSelectProfile(p.id)}
                      >
                        <Icon name="user" size={16} className="shrink-0 text-muted" />
                        <span className="min-w-0 flex-1 text-left">
                          <span className="block truncate text-[0.875rem] font-medium text-ink">身份 {idx + 1}</span>
                        </span>
                        {isBusyRow ? (
                          <Spinner />
                        ) : isActive ? (
                          <Icon name="check" size={15} className="text-clay" />
                        ) : null}
                      </button>
                    );
                  })}
                </div>
                <div className="profile-switcher-footer">
                  <button
                    type="button"
                    className="profile-switcher-add"
                    data-testid="unlock-add-profile-btn"
                    disabled={busy || switchingId !== null}
                    onClick={() => void handleCreateProfile()}
                  >
                    {switchingId === "__new__" ? <Spinner /> : <Icon name="plus" size={15} />}
                    <span>添加新身份</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </form>
    </main>
  );
}
