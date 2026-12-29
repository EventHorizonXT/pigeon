// 添加联系人：同中继成员（零信任核验一键添加）、按指纹查找 或 粘贴公钥 → 解析展示指纹与安全码 → 确认
import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import { inspectKeyMaterial } from "../lib/km";
import { normalizeFpr, safetyNumberV2, verifyBundleIntegrity } from "../lib/bundle";
import { normalizeRelayUrl, type RelayDirectoryMember } from "../lib/relay";
import { fingerprintGroups, type Contact } from "../lib/types";
import { Avatar, CopyButton, Field, Icon, Modal, Spinner, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";
import { pasteText } from "../lib/platform";

const MAX_PUBLIC_KEY_FILE_BYTES = 5 * 1024 * 1024;
const DIRECTORY_PAGE_SIZE = 50;

function canonicalScope(raw: string): string {
  const t = raw.trim();
  if (!t) return "";
  try {
    return normalizeRelayUrl(t, { allowInsecure: true });
  } catch {
    return t.replace(/\/+$/, "").toLowerCase();
  }
}

export default function AddContactModal({
  onClose,
  onAdded,
  onOpenServerSettings,
  suspended = false,
  initialMode,
}: {
  onClose: () => void;
  onAdded: (c: Contact) => void;
  onOpenServerSettings?: () => void;
  suspended?: boolean;
  initialMode?: "directory" | "lookup" | "paste";
}) {
  const {
    contacts = [],
    addContactFromKey,
    addContactByFingerprint,
    addContactFromRelayDirectory,
    listRelayDirectory,
    identity,
    pqAnchor,
    relayStatus,
    relayUrl = "",
    relayConnGen = 0,
    toast,
  } = useStore();
  const online = relayStatus === "online";
  const scopeUrl = online ? canonicalScope(relayUrl) : "";
  const relayScopeKey = online ? `${scopeUrl}#${relayConnGen}` : "";
  const scopeKeyRef = useRef(relayScopeKey);
  scopeKeyRef.current = relayScopeKey;

  const [mode, setMode] = useState<"directory" | "lookup" | "paste">(() => initialMode ?? (online ? "directory" : "paste"));
  const tabId = useId();
  const dirTabRef = useRef<HTMLButtonElement>(null);
  const lookupTabRef = useRef<HTMLButtonElement>(null);
  const pasteTabRef = useRef<HTMLButtonElement>(null);
  const [armored, setArmored] = useState("");
  const [lookupFpr, setLookupFpr] = useState("");
  const [info, setInfo] = useState<{ fingerprint: string; name: string; email: string } | null>(null);
  const [safety, setSafety] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const readSeqRef = useRef(0);

  // 同中继成员目录状态（严格绑定 canonicalRelayUrl#relayConnGen，切换中继立即清空并中止）
  const [dirQuery, setDirQuery] = useState("");
  const [loadedQuery, setLoadedQuery] = useState<string | null>(null);
  const [dirMembers, setDirMembers] = useState<RelayDirectoryMember[]>([]);
  const [dirNextOffset, setDirNextOffset] = useState(0);
  const [dirTotal, setDirTotal] = useState(0);
  const [dirHasMore, setDirHasMore] = useState(false);
  const [dirEnabled, setDirEnabled] = useState<boolean | null>(null);
  const [dirUnsupported, setDirUnsupported] = useState(false);
  const [dirLoading, setDirLoading] = useState(false);
  const [dirError, setDirError] = useState("");
  const [addingFpr, setAddingFpr] = useState<string | null>(null);
  const dirSeqRef = useRef(0);
  const dirAbortRef = useRef<AbortController | null>(null);
  const prevScopeRef = useRef(relayScopeKey);

  const contactFprSet = useMemo(() => {
    const s = new Set<string>();
    for (const c of contacts) {
      const n = normalizeFpr(c.fingerprint);
      if (n) s.add(n);
    }
    return s;
  }, [contacts]);

  // 切换中继或连接代次时立刻作废在途请求并清空旧中继全部目录状态（P1-3）
  useEffect(() => {
    if (prevScopeRef.current === relayScopeKey) return;
    prevScopeRef.current = relayScopeKey;
    dirAbortRef.current?.abort();
    dirSeqRef.current += 1;
    setDirQuery("");
    setLoadedQuery(null);
    setDirMembers([]);
    setDirNextOffset(0);
    setDirTotal(0);
    setDirHasMore(false);
    setDirEnabled(null);
    setDirUnsupported(false);
    setDirLoading(false);
    setDirError("");
    setAddingFpr(null);
  }, [relayScopeKey]);

  const fetchDirectory = useCallback(
    async (queryText: string, offset = 0, append = false, targetScopeKey = scopeKeyRef.current) => {
      if (!online || !listRelayDirectory || !targetScopeKey || scopeKeyRef.current !== targetScopeKey) return;
      const trimmed = queryText.trim();
      const capturedUrl = scopeUrl;
      const capturedGen = relayConnGen;
      dirAbortRef.current?.abort();
      const ctrl = new AbortController();
      dirAbortRef.current = ctrl;
      const seq = ++dirSeqRef.current;
      setDirLoading(true);
      setDirError("");
      try {
        const res = await listRelayDirectory({
          query: trimmed || undefined,
          limit: DIRECTORY_PAGE_SIZE,
          offset,
          signal: ctrl.signal,
          ...(capturedUrl ? { expectedRelayUrl: capturedUrl, expectedConnGen: capturedGen } : {}),
        });
        if (seq !== dirSeqRef.current || scopeKeyRef.current !== targetScopeKey) return;
        const rawStep = typeof res.rawCount === "number" ? res.rawCount : res.members.length;
        setDirUnsupported(Boolean(res.unsupported));
        setDirEnabled(res.unsupported ? false : res.enabled);
        setDirTotal(res.total);
        setDirHasMore(res.hasMore);
        setLoadedQuery(trimmed);
        setDirNextOffset(append ? offset + rawStep : rawStep);
        setDirMembers((prev) =>
          append
            ? [...prev, ...res.members.filter((m) => !prev.some((p) => p.fingerprint === m.fingerprint))]
            : res.members,
        );
      } catch (e) {
        if (seq !== dirSeqRef.current || scopeKeyRef.current !== targetScopeKey || ctrl.signal.aborted) return;
        setDirError(String(e).replace(/^Error:\s*/, ""));
      } finally {
        if (seq === dirSeqRef.current && scopeKeyRef.current === targetScopeKey) setDirLoading(false);
      }
    },
    [listRelayDirectory, online, relayConnGen, scopeUrl],
  );

  function changeDirQuery(nextQuery: string) {
    // P2-5: 输入变更立即中止旧请求并清空旧查询结果，防抖仅推迟新请求发送
    dirAbortRef.current?.abort();
    dirSeqRef.current += 1;
    setDirQuery(nextQuery);
    setLoadedQuery(null);
    setDirMembers([]);
    setDirNextOffset(0);
    setDirTotal(0);
    setDirHasMore(false);
    setDirError("");
    if (online && mode === "directory") {
      setDirLoading(true);
    }
  }

  useEffect(() => {
    if (mode !== "directory" || !online || !relayScopeKey) {
      dirAbortRef.current?.abort();
      return;
    }
    const targetScope = relayScopeKey;
    const timer = setTimeout(() => {
      void fetchDirectory(dirQuery, 0, false, targetScope);
    }, dirQuery.trim() ? 200 : 0);
    return () => clearTimeout(timer);
  }, [dirQuery, fetchDirectory, mode, online, relayScopeKey]);

  useEffect(() => {
    return () => {
      dirAbortRef.current?.abort();
    };
  }, []);

  async function addFromDirectory(member: RelayDirectoryMember) {
    if (busy || addingFpr) return;
    if (loadedQuery !== dirQuery.trim()) return;
    const startScope = scopeKeyRef.current;
    const capturedUrl = scopeUrl;
    const capturedGen = relayConnGen;
    setDirError("");
    setAddingFpr(member.fingerprint);
    try {
      const adder = addContactFromRelayDirectory ?? addContactByFingerprint;
      const contact = await adder(
        member.fingerprint,
        capturedUrl ? { expectedRelayUrl: capturedUrl, expectedConnGen: capturedGen } : undefined,
      );
      if (scopeKeyRef.current !== startScope) return;
      onAdded(contact);
    } catch (e) {
      if (scopeKeyRef.current !== startScope) return;
      setDirError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      if (scopeKeyRef.current === startScope) setAddingFpr(null);
    }
  }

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

  const anyBusy = busy || addingFpr !== null;
  const tabOrder = ["directory", "lookup", "paste"] as const;
  const tabRefs = { directory: dirTabRef, lookup: lookupTabRef, paste: pasteTabRef };

  function selectMode(next: "directory" | "lookup" | "paste") {
    if (anyBusy) return;
    setMode(next);
    setError("");
    setDirError("");
    tabRefs[next].current?.focus();
  }

  function handleTabKey(event: React.KeyboardEvent) {
    const idx = tabOrder.indexOf(mode);
    if (event.key === "ArrowRight") selectMode(tabOrder[(idx + 1) % tabOrder.length]);
    else if (event.key === "ArrowLeft") selectMode(tabOrder[(idx - 1 + tabOrder.length) % tabOrder.length]);
    else if (event.key === "Home") selectMode(tabOrder[0]);
    else if (event.key === "End") selectMode(tabOrder[tabOrder.length - 1]);
    else return;
    event.preventDefault();
  }

  function openServer() {
    // P0-1: 严格遵守全局单模态栈，禁止在 Modal 内嵌套渲染 ServerModal，统一由外层 Sheet 协调器挂起父表单
    if (onOpenServerSettings) {
      onOpenServerSettings();
    } else {
      toast?.("请先关闭当前窗口，再从侧栏底部打开「私人中继」设置", "info");
    }
  }

  const isDirty = Boolean(armored.trim() || lookupFpr.trim());

  return (
    <Modal title="添加联系人" onClose={onClose} dismissible={!anyBusy} dirty={isDirty} suspended={suspended} width={540}>
      <div className="flex flex-col gap-4">
        <div className="tabs tabs-3" role="tablist" aria-label="添加方式" onKeyDown={handleTabKey}>
          {(
            [
              ["directory", "同中继成员"],
              ["lookup", "按指纹查找"],
              ["paste", "粘贴公钥"],
            ] as const
          ).map(([m, label]) => (
            <button
              key={m}
              ref={tabRefs[m]}
              type="button"
              role="tab"
              id={`${tabId}-${m}-tab`}
              aria-controls={`${tabId}-${m}`}
              aria-selected={mode === m}
              tabIndex={mode === m ? 0 : -1}
              disabled={anyBusy}
              onClick={() => selectMode(m)}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "directory" ? (
          <div className="flex flex-col gap-3" role="tabpanel" id={`${tabId}-directory`} aria-labelledby={`${tabId}-directory-tab`}>
            {!online ? (
              <div className="rounded-xl bg-peach px-3.5 py-3 text-[0.8125rem] leading-6 text-clay">
                浏览同中继成员需要先连接私人中继。
                <button type="button" className="quiet-action ml-1 underline" onClick={openServer}>
                  连接中继
                </button>
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2">
                  <input
                    className={inputCls + " flex-1"}
                    aria-label="搜索同中继成员"
                    value={dirQuery}
                    onChange={(e) => changeDirQuery(e.target.value)}
                    placeholder="搜索昵称或指纹…"
                    disabled={anyBusy}
                  />
                  <button
                    type="button"
                    className={secondaryBtnCls + " shrink-0 px-3"}
                    aria-label="刷新成员目录"
                    title="刷新成员目录"
                    disabled={dirLoading || anyBusy}
                    onClick={() => void fetchDirectory(dirQuery, 0, false)}
                  >
                    {dirLoading ? <Spinner /> : <Icon name="refresh" size={15} />}
                  </button>
                </div>

                {dirError && (
                  <div className="error flex items-center justify-between gap-2" role="alert">
                    <span>{dirError}</span>
                    <button
                      type="button"
                      className="quiet-action shrink-0 underline"
                      onClick={() => void fetchDirectory(dirQuery, 0, false)}
                    >
                      重试
                    </button>
                  </div>
                )}

                {dirUnsupported ? (
                  <div className="space-y-3 rounded-xl bg-linen px-3.5 py-4 text-center text-[0.8125rem] leading-6 text-body ring-1 ring-line">
                    <p className="m-0">当前私人中继版本不支持成员目录，请升级服务端，或改用「按指纹查找」。</p>
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      <button
                        type="button"
                        className={secondaryBtnCls + " text-xs"}
                        data-testid="directory-disabled-lookup-btn"
                        disabled={anyBusy}
                        onClick={() => selectMode("lookup")}
                      >
                        <Icon name="search" size={14} />
                        去按指纹查找
                      </button>
                    </div>
                  </div>
                ) : dirEnabled === false ? (
                  <div className="space-y-3 rounded-xl bg-linen px-3.5 py-4 text-center text-[0.8125rem] leading-6 text-body ring-1 ring-line" data-testid="directory-closed-guide">
                    <p className="m-0">此中继已关闭成员目录。你仍可通过对方分享的完整指纹在「按指纹查找」中添加。</p>
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      <button
                        type="button"
                        className={primaryBtnCls + " text-xs"}
                        data-testid="directory-disabled-lookup-btn"
                        disabled={anyBusy}
                        onClick={() => selectMode("lookup")}
                      >
                        <Icon name="search" size={14} />
                        去按指纹查找
                      </button>
                      {identity?.fingerprint && (
                        <CopyButton text={identity.fingerprint} label="复制我的指纹" title="复制本机完整指纹发给好友" />
                      )}
                    </div>
                  </div>
                ) : loadedQuery !== dirQuery.trim() || (dirLoading && dirMembers.length === 0) ? (
                  <p className="flex items-center justify-center gap-2 rounded-xl bg-linen px-3.5 py-5 text-center text-[0.8125rem] text-muted">
                    <Spinner />正在获取同中继成员…
                  </p>
                ) : dirMembers.length === 0 ? (
                  <p className="rounded-xl bg-linen px-3.5 py-5 text-center text-[0.8125rem] text-muted">
                    {dirQuery.trim() ? "没有匹配的同中继成员" : "当前没有其他可发现成员"}
                  </p>
                ) : (
                  <div className="flex max-h-64 flex-col divide-y divide-line overflow-y-auto rounded-xl bg-surface ring-1 ring-line">
                    {dirMembers.map((m) => {
                      const alreadyAdded = contactFprSet.has(normalizeFpr(m.fingerprint));
                      const isAdding = addingFpr === m.fingerprint;
                      return (
                        <div key={m.fingerprint} className="flex items-center gap-3 px-3 py-2.5">
                          <Avatar name={m.displayName || "?"} size={36} />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-[0.8125rem] font-medium text-ink">{m.displayName}</span>
                              <span className="inline-flex items-center gap-1 text-[0.75rem] text-muted">
                                <span
                                  className="dot"
                                  data-status={m.online ? "online" : "disconnected"}
                                  aria-hidden="true"
                                />
                                {m.online ? "在线" : "离线"}
                              </span>
                              {m.hasBundle && (
                                <span className="rounded bg-sage px-1.5 py-0.5 text-[0.75rem] font-medium text-safe">
                                  抗量子
                                </span>
                              )}
                            </div>
                            <div className="truncate font-mono text-[0.75rem] text-muted">
                              {m.fingerprint.slice(0, 8)}…{m.fingerprint.slice(-8)}
                            </div>
                          </div>
                          {alreadyAdded ? (
                            <span className="shrink-0 rounded-full bg-linen px-2.5 py-1 text-[0.75rem] text-muted ring-1 ring-line">
                              已添加
                            </span>
                          ) : (
                            <button
                              type="button"
                              className={secondaryBtnCls + " min-h-8 shrink-0 px-3 py-1 text-[0.75rem]"}
                              disabled={anyBusy}
                              onClick={() => void addFromDirectory(m)}
                            >
                              {isAdding && <Spinner />}
                              {isAdding ? "验证中…" : "添加"}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {dirHasMore && loadedQuery === dirQuery.trim() && !dirUnsupported && dirEnabled !== false && (
                  <div className="flex items-center justify-between gap-2 text-[0.75rem] text-muted tabular-nums">
                    <span>已显示 {dirMembers.length} / {dirTotal} 位成员</span>
                    <button
                      type="button"
                      className="quiet-action text-clay"
                      disabled={dirLoading || anyBusy}
                      onClick={() => void fetchDirectory(dirQuery, dirNextOffset, true)}
                    >
                      {dirLoading ? "加载中…" : "加载更多"}
                    </button>
                  </div>
                )}

                <p className="hint">
                  添加时会在本机重新拉取并核验对方公钥指纹与抗量子签名（不信任中继返回的昵称）。
                </p>
              </>
            )}
          </div>
        ) : mode === "lookup" ? (
          <form
            role="tabpanel"
            id={`${tabId}-lookup`}
            aria-labelledby={`${tabId}-lookup-tab`}
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy && online && lookupFpr.trim()) void lookup();
            }}
          >
            <Field label="对方指纹" hint="40 或 64 位十六进制；对方需已在该私人中继注册">
              <input
                className={inputCls + " font-mono text-xs"}
                value={lookupFpr}
                onChange={(e) => { setLookupFpr(e.target.value); setError(""); }}
                placeholder="例如 9d870c63ecec…"
                disabled={busy || !online}
              />
            </Field>
            {!online && (
              <p className="rounded-xl bg-peach px-3 py-2 text-[0.8125rem] text-clay">
                按指纹查找需要先连接私人中继。
                <button type="button" className="quiet-action underline" onClick={openServer}>连接中继</button>
              </p>
            )}
            {error && <p className="error" role="alert">{error}</p>}
            <button type="submit" className={primaryBtnCls} disabled={busy || !online || !lookupFpr.trim()}>
              {busy && <Spinner />}
              {busy ? "查找中…" : "查找并添加"}
            </button>
          </form>
        ) : (
          <div className="flex flex-col gap-4" role="tabpanel" id={`${tabId}-paste`} aria-labelledby={`${tabId}-paste-tab`}>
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
                  className="touch-target-icon flex shrink-0 items-center justify-center rounded-lg border border-line bg-surface px-2.5 text-body hover:bg-fold"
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
              <div className="flex flex-col gap-4 rounded-xl bg-linen p-4 ring-1 ring-line">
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
                    {info.email && <div className="mt-0.5 text-[0.75rem] text-muted">{info.email}</div>}
                  </div>
                </div>
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[0.75rem] font-medium text-body">指纹</span>
                    <CopyButton text={info.fingerprint} label="复制" />
                  </div>
                  <div className="font-mono text-[0.75rem] leading-5 text-body">{fingerprintGroups(info.fingerprint)}</div>
                </div>
                {safety && (
                  <div>
                    <span className="mb-1 block text-[0.75rem] font-medium text-body">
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
              <button type="button" className="button secondary" disabled={busy} onClick={onClose}>
                取消
              </button>
              <button type="button" className={primaryBtnCls} disabled={!armored.trim() || busy} onClick={() => info ? confirm() : parse()}>
                {busy && <Spinner />}
                {info ? (busy ? "添加中…" : "添加联系人") : (busy ? "解析中…" : "解析公钥")}
              </button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
