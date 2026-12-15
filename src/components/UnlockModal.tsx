// 启动解锁：受口令保护的私钥需要输入口令才能使用
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { Avatar, Icon } from "./common";

export default function UnlockModal() {
  const { identity, unlock } = useStore();
  const [pass, setPass] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError("");
    try {
      await unlock(pass);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="landing">
      <form className="unlock-content" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
        <Avatar name={identity?.name ?? ""} size={60} />
        <h1 className="mt-4 text-xl font-semibold">解锁密鸽</h1>
        <p className="prose-copy mb-5 mt-2">
          {identity?.name}，{identity?.hasPassphrase ? "输入私钥口令，继续加密通信。" : "本机私钥未设口令，点击解锁后继续通信。"}
        </p>
        {identity?.hasPassphrase && (
          <input
            type="password"
            className="input"
            placeholder="私钥口令"
            aria-label="私钥口令"
            autoFocus
            autoComplete="current-password"
            value={pass}
            onChange={(event) => setPass(event.target.value)}
            required
          />
        )}
        {error && <p className="error mt-2" role="alert">{error}</p>}
        <button className="button primary mt-4 w-full" disabled={busy || (!!identity?.hasPassphrase && !pass)}>
          <Icon name="unlock" size={16} />{busy ? "解锁中…" : "解锁"}
        </button>
      </form>
    </main>
  );
}
