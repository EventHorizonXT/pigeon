// 设置页：身份信息、公钥导出、私钥备份、口令管理、接收参数、危险区
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups } from "../lib/types";
import { Avatar, BackButton, ConfirmDialog, CopyButton, Field, Icon, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";
import { saveTextFile } from "../lib/platform";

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
  } = useStore();
  const [oldPass, setOldPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newPass2, setNewPass2] = useState("");
  const [passError, setPassError] = useState("");
  const [changingPass, setChangingPass] = useState(false);
  const [confirmRemovePass, setConfirmRemovePass] = useState(false);
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [blockSizeDraft, setBlockSizeDraft] = useState(String(settings.blockSize));
  const [savingBlockSize, setSavingBlockSize] = useState(false);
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

  const removePass = identity.hasPassphrase && !newPass && !newPass2;
  const canChangePass = !changingPass && (identity.hasPassphrase ? !!oldPass : !!newPass);
  const blockSize = Number(blockSizeDraft);
  const validSize = Number.isInteger(blockSize) && blockSize >= 64 && blockSize <= 8000;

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
                当前私钥以明文保存在本机数据库中。建议在下方设置口令加密保护。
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
                  <Field label="完整备份加密口令（至少 6 位）" hint="建议与本机身份口令保持一致，恢复时需输入此口令">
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
                    <input type="password" autoComplete="current-password" readOnly={changingPass} className={inputCls} value={oldPass} onChange={(e) => setOldPass(e.target.value)} />
                  </Field>
                )}
                <div className="flex gap-2">
                  <Field label="新口令">
                    <input type="password" autoComplete="new-password" readOnly={changingPass} className={inputCls} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
                  </Field>
                  <Field label="确认新口令">
                    <input type="password" autoComplete="new-password" readOnly={changingPass} className={inputCls} value={newPass2} onChange={(e) => setNewPass2(e.target.value)} />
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
                description="私钥将以明文保存在本机，启动密鸽时无需再输入口令。"
                action="确认移除"
                onConfirm={async () => { await changePass(oldPass, ""); setOldPass(""); }}
                onClose={() => setConfirmRemovePass(false)}
              />
            )}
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

          {/* 密钥与信任 v2（抗量子） */}
          <Section title="密钥与信任">
            <p className="hint mb-3">抗量子混合加密 X25519 + ML-KEM-768，双签名 Ed25519 + ML-DSA-65</p>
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
              </p>
            </div>
            <button
              className={secondaryBtnCls}
              onClick={() => rotateKeys().catch((e) => toast(String(e).replace(/^Error:\s*/, ""), "error"))}
              disabled={!unlocked}
            >
              <Icon name="key" size={15} />
              立即滚动封装钥
            </button>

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
            密鸽 Pigeon v0.1.0 · OpenPGP 椭圆曲线端到端加密 · 数据仅存本机
          </div>
        </div>
      </div>
    </div>
  );
}
