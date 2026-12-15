// 首次启动引导：创建身份或导入已有私钥
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { Field, PigeonIcon, inputCls, primaryBtnCls } from "./common";
import type { CurveId } from "../lib/pgp";

export default function Onboarding() {
  const { createIdentity, importIdentityFlow } = useStore();
  const [mode, setMode] = useState<"create" | "import">("create");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // 创建
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [curve, setCurve] = useState<CurveId>("curve25519");

  // 导入
  const [armored, setArmored] = useState("");
  const [importPass, setImportPass] = useState("");

  async function submitCreate() {
    if (!name.trim()) return setError("请输入昵称");
    setBusy(true);
    setError("");
    try {
      await createIdentity({ name: name.trim(), email: email.trim(), passphrase, curve });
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
      return setError("请粘贴完整加密备份 JSON 或 PGP 私钥（BEGIN PGP PRIVATE KEY BLOCK）");
    }
    setBusy(true);
    setError("");
    try {
      await importIdentityFlow(trimmed, importPass);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="onboarding">
      <div className="onboarding-content">
        <header>
          <PigeonIcon />
          <h1>密鸽 Pigeon</h1>
          <p className="prose-copy mt-3">加入加密房间，或离线交换密文。<br />私钥保存在这台设备上。</p>
        </header>
        <div className="min-w-0">
          <div className="tabs mb-5" role="group" aria-label="身份设置方式">
            {(["create", "import"] as const).map((m) => (
              <button
                key={m}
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
            onChange={() => setError("")}
          >
            <fieldset className="flex min-w-0 flex-col gap-4" disabled={busy}>
              {mode === "create" ? (
                <>
                  <Field label="昵称">
                    <input required autoComplete="nickname" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="你的名字" />
                  </Field>
                  <Field label="邮箱（可选，仅用于标识密钥）">
                    <input type="email" autoComplete="email" className={inputCls} value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" />
                  </Field>
                  <Field label="私钥口令（可选）" hint={passphrase ? "每次打开密鸽时需要输入此口令，请妥善保存。" : "留空时，私钥将以明文保存在本机。"}>
                    <input
                      type="password"
                      autoComplete="new-password"
                      className={inputCls}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="设置口令保护私钥"
                    />
                  </Field>
                  <Field label="椭圆曲线">
                    <select className={inputCls} value={curve} onChange={(e) => setCurve(e.target.value as CurveId)}>
                      <option value="curve25519">Curve25519（推荐）</option>
                      <option value="p256">NIST P-256（兼容性更好）</option>
                    </select>
                  </Field>
                </>
              ) : (
                <>
                  <Field label="完整加密备份或 PGP 私钥" hint="密鸽的 JSON 备份包含抗量子密钥。仅导入 PGP 私钥时会生成新的抗量子密钥。">
                    <textarea
                      required
                      autoComplete="off"
                      spellCheck={false}
                      className={inputCls + " h-32 resize-none font-mono text-xs"}
                      value={armored}
                      onChange={(e) => setArmored(e.target.value)}
                      placeholder="粘贴完整加密备份 JSON 或 PGP 私钥…"
                    />
                  </Field>
                  <Field label="备份 / 私钥口令" hint="若导入无口令的 PGP 私钥且填写了口令，将为本机私钥与抗量子密钥统一设置该口令">
                    <input
                      type="password"
                      autoComplete="current-password"
                      className={inputCls}
                      value={importPass}
                      onChange={(e) => setImportPass(e.target.value)}
                    />
                  </Field>
                </>
              )}
              {error && <p role="alert" className="error">{error}</p>}
              <button type="submit" className={primaryBtnCls} disabled={busy}>
                {mode === "create" ? (busy ? "正在生成密钥…" : "创建身份") : (busy ? "正在导入…" : "导入身份")}
              </button>
            </fieldset>
          </form>
        </div>
      </div>
    </main>
  );
}
