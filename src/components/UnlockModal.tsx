// 安全锁屏门禁页：默认仅展示上次使用的身份档案与口令输入框；点击「切换身份」展开本机身份列表与新建入口
import React, { useRef, useState } from "react";
import { useStore } from "../lib/store";
import { Avatar, Icon, PigeonIcon, Spinner } from "./common";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";

function shortFpTail(fp: string | null | undefined): string {
  if (!fp) return "";
  const clean = fp.replace(/\s+/g, "").toUpperCase();
  if (clean.length <= 8) return clean;
  const tail = clean.slice(-8);
  return `${tail.slice(0, 4)} ${tail.slice(4, 8)}`;
}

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
  const activeProfile = profiles.find((p) => p.id === activeProfileId) ?? profiles[0] ?? null;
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
        {activeProfile && canSwitchProfiles && (
          <div className="unlock-profile-pill" data-testid="unlock-active-profile">
            <Avatar name={activeProfile.label} size={26} />
            <span className="truncate font-medium text-ink">{activeProfile.label}</span>
            {activeProfile.fingerprintPrefix && (
              <span className="font-mono text-[0.75rem] text-muted">{shortFpTail(activeProfile.fingerprintPrefix)}</span>
            )}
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
              className="input pr-10"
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
              <div className="profile-switcher-card" role="region" aria-label="本机身份列表" data-testid="unlock-profile-list">
                <div className="profile-switcher-items">
                  {profiles.map((p) => {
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
                        <Avatar name={p.label} size={28} />
                        <span className="min-w-0 flex-1 text-left">
                          <span className="block truncate text-[0.875rem] font-medium text-ink">{p.label}</span>
                          {p.fingerprintPrefix && (
                            <span className="block font-mono text-[0.72rem] text-muted">
                              {shortFpTail(p.fingerprintPrefix)}
                            </span>
                          )}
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
