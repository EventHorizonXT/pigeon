// 安全锁屏门禁页：打开界面必须先输入正确访问口令才能查看任何页面内容，锁屏态不泄露昵称/头像/邮箱/指纹
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { Icon, PigeonIcon, Spinner } from "./common";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";

export default function UnlockModal() {
  const { gateHasPassphrase, unlock } = useStore();
  const [pass, setPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useBackHandler(busy, () => {}, { priority: BACK_PRIORITY.ONBOARDING, dismissible: false });
  const needsPassphrase = gateHasPassphrase !== false;

  async function submit() {
    if (busy || (needsPassphrase && !pass)) return;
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

  return (
    <main className="landing" aria-label="密鸽安全锁屏">
      <form className="unlock-content" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
        <PigeonIcon />
        <h1 className="mt-2 text-2xl font-semibold text-ink">密鸽已锁定</h1>
        <p className="prose-copy mb-6 mt-2">
          {needsPassphrase
            ? "请输入访问口令以解锁本机密钥与会话。"
            : "当前身份尚未设置访问口令，解锁后建议前往设置开启锁屏保护。"}
        </p>
        {needsPassphrase && (
          <div className="password-wrap">
            <input
              type={showPass ? "text" : "password"}
              className="input pr-10"
              placeholder="输入访问口令"
              aria-label="访问口令"
              autoFocus
              autoComplete="current-password"
              readOnly={busy}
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
        <button type="submit" className="button primary mt-4 w-full" disabled={busy || (needsPassphrase && !pass)}>
          {busy ? <Spinner /> : <Icon name="unlock" size={16} />}
          {busy ? "正在验证…" : "解锁"}
        </button>
      </form>
    </main>
  );
}
