// 添加联系人：粘贴公钥 或 按指纹向服务器查找 → 解析展示指纹与安全码 → 确认
import React, { useRef, useState } from "react";
import { useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { inspectKeyMaterial } from "../lib/km";
import { safetyNumberV2, verifyBundleIntegrity } from "../lib/bundle";
import { fingerprintGroups, type Contact } from "../lib/types";
import { Avatar, CopyButton, Field, Icon, Modal, inputCls, primaryBtnCls } from "./common";
import { pasteText } from "../lib/platform";
import ServerModal from "./ServerModal";

const MAX_PUBLIC_KEY_FILE_BYTES = 5 * 1024 * 1024;

export default function AddContactModal({ onClose, onAdded }: { onClose: () => void; onAdded: (c: Contact) => void }) {
  const { addContactFromKey, addContactByFingerprint, identity, pqAnchor, relayStatus } = useStore();
  const [mode, setMode] = useState<"paste" | "lookup">("paste");
  const [armored, setArmored] = useState("");
  const [lookupFpr, setLookupFpr] = useState("");
  const [info, setInfo] = useState<{ fingerprint: string; name: string; email: string } | null>(null);
  const [safety, setSafety] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [showServer, setShowServer] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const readSeqRef = useRef(0);

  async function parse(fromClipboard = false, overrideText?: string) {
    if (busy || !identity) return;
    setBusy(true);
    setError("");
    try {
      const text = overrideText !== undefined
        ? overrideText.trim()
        : fromClipboard
          ? (await pasteText())?.trim()
          : armored.trim();
      if (!text) return setError("请手动粘贴对方的公钥或密钥束。");
      setInfo(null);
      const key = inspectKeyMaterial(text);
      if (key.kind === "invalid") return setError(key.reason);
      if (key.kind === "empty") return setError("请粘贴完整公钥。");
      let peerAnchor: string | null = null;
      if (key.kind === "bundle-v2") {
        const result = await verifyBundleIntegrity(key.bundle, { requirePgpSig: true });
        if (!result.ok) return setError(result.reason ?? "密钥束校验失败。");
        peerAnchor = result.pqAnchor;
      }
      const parsed = await pgp.inspectPublicKey(key.kind === "bundle-v2" ? key.bundle.pgp : key.pgpArmor);
      const code = peerAnchor && pqAnchor
        ? await safetyNumberV2({ pgpFpr: identity.fingerprint, pqFpr: pqAnchor }, { pgpFpr: parsed.fingerprint, pqFpr: peerAnchor })
        : await pgp.safetyNumber(identity.fingerprint, parsed.fingerprint);
      setArmored(text);
      setSafety(code);
      setName(parsed.name);
      setInfo(parsed);
    } catch {
      setError("无法解析公钥，请确认内容完整后重试。");
    } finally {
      setBusy(false);
    }
  }

  async function lookup() {
    setError("");
    setBusy(true);
    try {
      const contact = await addContactByFingerprint(lookupFpr.trim());
      // 查找到的联系人直接完成添加
      onAdded(contact);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    if (!info) return;
    setBusy(true);
    try {
      const c = await addContactFromKey(armored.trim(), name);
      onAdded(c);
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="添加联系人" onClose={onClose} dismissible={!busy} width={520}>
      <div className="flex flex-col gap-4">
        <div className="tabs">
          {(
            [
              ["paste", "粘贴公钥"],
              ["lookup", "按指纹查找"],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              disabled={busy}
              aria-pressed={mode === m}
              onClick={() => {
                setMode(m);
                setError("");
              }}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "lookup" ? (
          <form className="flex flex-col gap-4" onSubmit={(event) => {
            event.preventDefault();
            if (!busy && relayStatus === "online" && lookupFpr.trim()) void lookup();
          }}>
            <Field label="对方指纹" hint="40 或 64 位十六进制；对方需已在该服务器注册">
              <input
                className={inputCls + " font-mono text-xs"}
                value={lookupFpr}
                onChange={(e) => { setLookupFpr(e.target.value); setError(""); }}
                placeholder="例如 9d870c63ecec…"
                disabled={busy || relayStatus !== "online"}
              />
            </Field>
            {relayStatus !== "online" && (
              <p className="rounded-lg bg-peach px-3 py-2 text-[13px] text-clay">
                按指纹查找需要先连接经典中继。
                <button type="button" className="quiet-action underline" onClick={() => setShowServer(true)}>连接中继</button>
              </p>
            )}
            {error && <p className="error" role="alert">{error}</p>}
            <button type="submit" className={primaryBtnCls} disabled={busy || relayStatus !== "online" || !lookupFpr.trim()}>
              {busy ? "查找中…" : "查找并添加"}
            </button>
          </form>
        ) : (
          <>
            <div>
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <label className="field-label mb-0" htmlFor="contact-public-key">对方的公钥或密钥束</label>
                <button
                  type="button"
                  className="quiet-action text-xs"
                  disabled={busy}
                  onClick={() => fileInputRef.current?.click()}
                >
                  <Icon name="upload" size={14} />从文件导入
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  hidden
                  aria-label="选择联系人公钥文件"
                  accept=".asc,.json,.txt,.pub,.key,.pgp"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    e.target.value = "";
                    if (!f) return;
                    // P2-05: 选超大文件前同样先递增序号，避免先前慢读覆盖错误提示或手动输入
                    const seq = ++readSeqRef.current;
                    if (f.size > MAX_PUBLIC_KEY_FILE_BYTES) {
                      setError("所选公钥文件超过 5 MiB 上限，请确认选择了正确的文件");
                      return;
                    }
                    try {
                      const buf = new Uint8Array(await f.arrayBuffer());
                      if (seq !== readSeqRef.current) return;
                      const decoded = new TextDecoder("utf-8", { fatal: false }).decode(buf);
                      const looksText =
                        decoded.trimStart().startsWith("{") || decoded.includes("BEGIN PGP PUBLIC KEY BLOCK");
                      const content = looksText ? decoded : await pgp.binaryPublicKeyToArmored(buf);
                      if (seq !== readSeqRef.current) return;
                      setArmored(content);
                      setInfo(null);
                      await parse(false, content);
                    } catch {
                      if (seq !== readSeqRef.current) return;
                      setError("无法读取或解析所选公钥文件（支持 JSON 密钥束、ASCII .asc 或二进制 .pgp 公钥）");
                    }
                  }}
                />
              </div>
              <div className="flex gap-2">
                <textarea
                  id="contact-public-key"
                  className={inputCls + " h-28 resize-none font-mono text-xs"}
                  value={armored}
                  readOnly={busy}
                  spellCheck={false}
                  onChange={(e) => { readSeqRef.current += 1; setInfo(null); setError(""); setArmored(e.target.value); }}
                  placeholder="选择本地 .asc / .json 文件，或粘贴对方发来的公钥…"
                />
                <button
                  type="button"
                  className="shrink-0 rounded-lg border border-line px-2.5 text-body hover:bg-linen"
                  title="从剪贴板粘贴"
                  aria-label="从剪贴板粘贴"
                  disabled={busy}
                  onClick={() => void parse(true)}
                >
                  <Icon name="paste" size={16} />
                </button>
              </div>
              <p className="hint mt-1">支持 PGP 公钥（.asc）和密鸽抗量子密钥束（JSON）。请勿粘贴私钥。</p>
            </div>

            {info && (
              <div className="flex flex-col gap-4 rounded-lg bg-linen p-4 ring-1 ring-line">
                <div className="flex items-center gap-3">
                  <Avatar name={info.name || "?"} size={44} />
                  <div className="min-w-0 flex-1">
                    <input
                      className="input"
                      aria-label="备注名"
                      readOnly={busy}
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="备注名"
                    />
                    {info.email && <div className="mt-0.5 text-[12px] text-muted">{info.email}</div>}
                  </div>
                </div>
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[12px] font-medium text-body">指纹</span>
                    <CopyButton text={info.fingerprint} label="复制" />
                  </div>
                  <div className="font-mono text-[12px] leading-5 text-body">{fingerprintGroups(info.fingerprint)}</div>
                </div>
                {safety && (
                  <div>
                    <span className="mb-1 block text-[12px] font-medium text-body">
                      与对方当面比对安全码，确认密钥一致
                    </span>
                    <div className="safety-grid">
                      {safety.split(" ").map((g, i) => (
                        <span key={i}>{g}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {error && <p className="error" role="alert">{error}</p>}

            <div className="flex justify-end gap-2">
              <button className="button secondary" disabled={busy} onClick={onClose}>
                取消
              </button>
              <button className={primaryBtnCls} disabled={!armored.trim() || busy} onClick={() => info ? confirm() : parse()}>
                {info ? (busy ? "添加中…" : "添加联系人") : (busy ? "解析中…" : "解析公钥")}
              </button>
            </div>
          </>
        )}
      </div>
      {showServer && <ServerModal onClose={() => setShowServer(false)} />}
    </Modal>
  );
}
