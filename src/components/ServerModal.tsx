// 私人中继中心：Tab 1 连接私人中继（Workers / Rust），Tab 2 部署 Cloudflare Workers 中继（推荐默认）
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { formatFileSize } from "../lib/fileTransfer";
import { openExternalUrl } from "../lib/platform";
import { encodeQrMatrix, qrMatrixToSvgPath } from "../lib/qrcode";
import { InvitationStep } from "./InvitationStep";
import { useStore, type InviteResult } from "../lib/store";
import { normalizeRelayUrl, type RelayHealthInfo } from "../lib/relay";
import {
  buildCloudflareRelayCommands,
  buildCloudflareRelayDeployUrl,
  buildRelayEnvBlock,
  buildRelayInvite,
  generateRoomSecret,
  parseRelayInvite,
  sanitizeRelayWorkerName,
} from "../lib/roomInvite";
import { CopyButton, Field, Icon, Modal, Spinner, Switch, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";
import { deriveRelayDisplayState, RelayConnectedGuide, RelayMetadataNotice } from "./ConnectionGuide";

function canonicalRelayScope(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    if (/^pigeon:\/\/relay\b/i.test(trimmed)) {
      return normalizeRelayUrl(parseRelayInvite(trimmed).url, { allowInsecure: true });
    }
    return normalizeRelayUrl(trimmed, { allowInsecure: true });
  } catch {
    return trimmed.replace(/\/+$/, "").toLowerCase();
  }
}

export default function ServerModal({
  onClose,
  onStartChat,
  suspended = false,
  initialTab = "connect",
  returnTo,
  onOpenDirectory,
  onOpenFingerprintLookup,
}: {
  onClose: () => void;
  onStartChat?: (contactId: number) => void;
  suspended?: boolean;
  initialTab?: "connect" | "deploy";
  returnTo?: "新建房间" | "添加联系人";
  onOpenDirectory?: () => void;
  onOpenFingerprintLookup?: () => void;
}) {
  const {
    identity,
    myBundleHash = null,
    relayUrl,
    relaySecret,
    relayError,
    relayStatus,
    relayServerName,
    relayHidden = false,
    relayServerHidden = null,
    relayDirectoryEnabled = null,
    relayVisibilityBusy = false,
    relayBlobBypass,
    relayQueueStats = null,
    relayQueueStatsUpdatedAt = null,
    refreshRelayQueueStats,
    getRelayHiddenForUrl,
    setRelayHidden,
    probeRelay,
    connectRelay,
    disconnectRelay,
    cancelInviteVerification,
    verifyRelayInviter,
    toast,
  } = useStore();
  const [invitation, setInvitation] = useState<InviteResult | null>();
  const inviteTaskSeqRef = useRef(0);
  const inviteTaskIdRef = useRef<string | null>(null);
  const lastInviteAttemptRef = useRef<{
    url: string;
    secret: string;
    inviterFpr: string;
    bundleHash?: string;
    hidden?: boolean;
  } | null>(null);
  const id = useId();
  const connectFormId = `${id}-connect-form`;
  const connectTabRef = useRef<HTMLButtonElement>(null);
  const deployTabRef = useRef<HTMLButtonElement>(null);
  const urlInputRef = useRef<HTMLInputElement>(null);

  const [tab, setTab] = useState<"connect" | "deploy">(initialTab);

  // Tab 1: 连接草稿（口令草稿严格绑定当前规范化端点，切换地址或取消连接立即清空）
  const [url, setUrl] = useState(relayUrl);
  const [secretScopeUrl, setSecretScopeUrl] = useState(() => canonicalRelayScope(relayUrl));
  const [secret, setSecret] = useState(() => (relayUrl ? relaySecret : ""));
  const prevRelayUrlRef = useRef(relayUrl);
  const [inviteName, setInviteName] = useState("");
  const [invitePeerInfo, setInvitePeerInfo] = useState<{ fpr: string; bundleHash?: string } | null>(null);
  const [corruptedIdentityMsg, setCorruptedIdentityMsg] = useState("");
  const [confirmConnectWithoutIdentity, setConfirmConnectWithoutIdentity] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(true);
  const [showQrInvite, setShowQrInvite] = useState(false);
  const [includeMyIdentityInQr, setIncludeMyIdentityInQr] = useState(true);
  const [showSecret, setShowSecret] = useState(false);
  const [hiddenDraft, setHiddenDraft] = useState<{ scope: string; value: boolean; opGen: number } | null>(null);
  // P1-04: 追踪用户是否主动点击过当前中继的隐藏复选框；未交互时手动连接绝不发送 discoverable:true 覆盖已有隐藏账号
  const [hiddenTouchedScope, setHiddenTouchedScope] = useState<string | null>(null);
  const toggleOpGenRef = useRef(0);
  const currentScopeRef = useRef(canonicalRelayScope(relayUrl));
  const [busy, setBusy] = useState<"probe" | "connect" | null>(null);
  const [refreshingStats, setRefreshingStats] = useState(false);
  const [statsRefreshError, setStatsRefreshError] = useState<string | null>(null);
  const [preview, setPreview] = useState<RelayHealthInfo | null>(null);
  const [localError, setLocalError] = useState("");

  useEffect(() => {
    setStatsRefreshError(null);
    if (relayStatus !== "online") {
      return;
    }
    if (refreshRelayQueueStats) {
      let active = true;
      void refreshRelayQueueStats()
        .then((res) => {
          if (!active) return;
          if (res) {
            setStatsRefreshError(null);
          } else {
            setStatsRefreshError("刷新水位超时或中继暂不支持查询，以下为上次缓存数据（可能已陈旧）");
          }
        })
        .catch(() => {
          if (active) setStatsRefreshError("刷新水位失败，以下为上次缓存数据（可能已陈旧）");
        });
      return () => {
        active = false;
      };
    }
  }, [relayStatus, relayUrl, refreshRelayQueueStats]);

  useEffect(() => {
    const prev = prevRelayUrlRef.current;
    prevRelayUrlRef.current = relayUrl;
    if (prev && !relayUrl) {
      const prevScope = canonicalRelayScope(prev);
      if (!secretScopeUrl || secretScopeUrl === prevScope) {
        toggleOpGenRef.current += 1;
        currentScopeRef.current = "";
        setSecret("");
        setSecretScopeUrl("");
        setHiddenDraft(null);
        setHiddenTouchedScope(null);
        setInviteName("");
        setInvitePeerInfo(null);
        setPreview(null);
      }
    }
  }, [relayUrl, secretScopeUrl]);

  // Tab 2: Workers 一键部署草稿
  const [relayName, setRelayName] = useState("密鸽私人中继");
  const [initialDeploySecret] = useState(() => generateRoomSecret());
  const [deploySecret, setDeploySecret] = useState(initialDeploySecret);
  const [workerId] = useState(() => crypto.getRandomValues(new Uint32Array(1))[0].toString(16));
  const [restricted, setRestricted] = useState(false);
  const [extraFprs, setExtraFprs] = useState("");

  const online = relayStatus === "online";
  const connecting = relayStatus === "connecting";
  const displayState = deriveRelayDisplayState(relayStatus, relayError);
  const hasError = displayState === "error";

  useEffect(() => {
    if (!online) {
      setShowQrInvite(false);
    }
  }, [online]);

  const parsedExtraFprs = extraFprs
    .split(/[,，;；\n]/)
    .map((item) => item.replace(/\s+/g, "").toLowerCase())
    .filter(Boolean);
  const invalidFpr = restricted && parsedExtraFprs.some((fpr) => !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(fpr));
  const allowedFprs = restricted && identity ? [identity.fingerprint, ...parsedExtraFprs] : [];
  const workerName = sanitizeRelayWorkerName(relayName) + "-" + workerId;
  const deployConfig = {
    relayName: relayName.trim() || "密鸽私人中继",
    secret: deploySecret,
    allowedFprs,
    workerName,
  };
  const envBlock = buildRelayEnvBlock(deployConfig);
  const cliSnippet = buildCloudflareRelayCommands(deployConfig);
  const deployUrl = buildCloudflareRelayDeployUrl();

  function selectTab(next: "connect" | "deploy") {
    setTab(next);
    const ref = next === "connect" ? connectTabRef : deployTabRef;
    ref.current?.focus();
  }

  function handleTabKey(event: React.KeyboardEvent) {
    if (event.key === "Home") selectTab("connect");
    else if (event.key === "End") selectTab("deploy");
    else if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
      selectTab(tab === "connect" ? "deploy" : "connect");
    } else return;
    event.preventDefault();
  }

  const cancelActiveInvite = () => {
    const tid = inviteTaskIdRef.current;
    inviteTaskIdRef.current = null;
    if (tid) cancelInviteVerification?.(tid);
  };

  useEffect(() => {
    return () => {
      const tid = inviteTaskIdRef.current;
      inviteTaskIdRef.current = null;
      if (tid) cancelInviteVerification?.(tid);
    };
  }, [cancelInviteVerification]);

  const handleClose = () => {
    cancelActiveInvite();
    onClose();
  };

  const handleBackFromInvitation = () => {
    cancelActiveInvite();
    setInvitation(undefined);
    setLocalError("");
  };

  const launchInviteVerification = (attempt: {
    url: string;
    secret: string;
    inviterFpr: string;
    bundleHash?: string;
    hidden?: boolean;
  }) => {
    cancelActiveInvite();
    const taskId = `srv_inv_${++inviteTaskSeqRef.current}_${Date.now()}`;
    inviteTaskIdRef.current = taskId;
    lastInviteAttemptRef.current = attempt;
    setInvitation(null);
    const onInviteResult = (res: InviteResult) => {
      if (inviteTaskIdRef.current !== taskId || res.taskId !== taskId) return;
      setInvitation(res);
    };
    const alreadySameOnline =
      relayStatus === "online" &&
      relayUrl &&
      normalizeRelayUrl(relayUrl, { allowInsecure: true }) === attempt.url;
    if (alreadySameOnline && verifyRelayInviter) {
      const started = verifyRelayInviter({
        url: attempt.url,
        inviterFpr: attempt.inviterFpr,
        ...(attempt.bundleHash ? { expectedBundleHash: attempt.bundleHash } : {}),
        taskId,
        onInviteResult,
      });
      if (started) return;
    }
    connectRelay(attempt.url, attempt.secret, {
      ...(typeof attempt.hidden === "boolean" ? { hidden: attempt.hidden } : {}),
      inviterFpr: attempt.inviterFpr,
      ...(attempt.bundleHash ? { expectedBundleHash: attempt.bundleHash } : {}),
      taskId,
      onInviteResult,
    });
  };

  const handleRetryInvitation = () => {
    const attempt = lastInviteAttemptRef.current;
    if (!attempt) {
      handleBackFromInvitation();
      return;
    }
    launchInviteVerification(attempt);
  };

  function changeUrl(value: string) {
    cancelActiveInvite();
    setPreview(null);
    setLocalError("");
    setCorruptedIdentityMsg("");
    setConfirmConnectWithoutIdentity(false);
    if (/^pigeon:\/\/relay\?/i.test(value.trim())) {
      try {
        const invite = parseRelayInvite(value);
        const inviteScope = canonicalRelayScope(invite.url);
        if (inviteScope !== currentScopeRef.current) {
          toggleOpGenRef.current += 1;
          currentScopeRef.current = inviteScope;
          setHiddenDraft(null);
          setHiddenTouchedScope(null);
        }
        setUrl(invite.url);
        setSecret(invite.secret);
        setSecretScopeUrl(inviteScope);
        setInviteName(invite.name);
        setInvitePeerInfo(invite.inviterFpr ? { fpr: invite.inviterFpr, bundleHash: invite.bundleHash } : null);
        setCorruptedIdentityMsg(invite.corruptedIdentity ?? "");
        setAdvancedOpen(!invite.secret && !invite.inviterFpr);
        return;
      } catch (e) {
        setLocalError(String(e).replace(/^Error:\s*/, ""));
      }
    } else {
      setInviteName("");
      setInvitePeerInfo(null);
      setAdvancedOpen(true);
    }
    const nextScope = canonicalRelayScope(value);
    if (nextScope !== secretScopeUrl) {
      setSecret("");
      setSecretScopeUrl(nextScope);
    }
    if (nextScope !== currentScopeRef.current) {
      toggleOpGenRef.current += 1;
      currentScopeRef.current = nextScope;
      setHiddenDraft(null);
      setHiddenTouchedScope(null);
    }
    setUrl(value);
  }

  function handleDisconnectOrCancel() {
    disconnectRelay();
    toggleOpGenRef.current += 1;
    currentScopeRef.current = "";
    setSecret("");
    setSecretScopeUrl("");
    setHiddenDraft(null);
    setHiddenTouchedScope(null);
    setInviteName("");
    setInvitePeerInfo(null);
    setPreview(null);
    setLocalError("");
  }

  async function doProbe() {
    if (busy || !url.trim()) return;
    setBusy("probe");
    setLocalError("");
    setPreview(null);
    try {
      const parsedInvite = /^pigeon:\/\/relay\?/i.test(url.trim()) ? parseRelayInvite(url) : null;
      const normalized = parsedInvite ? parsedInvite.url : parseRelayInvite(url).url;
      const nextScope = canonicalRelayScope(normalized);
      if (parsedInvite) {
        setSecret(parsedInvite.secret);
        setSecretScopeUrl(nextScope);
      } else if (nextScope !== secretScopeUrl) {
        setSecret("");
        setSecretScopeUrl(nextScope);
      }
      if (nextScope !== currentScopeRef.current) {
        toggleOpGenRef.current += 1;
        currentScopeRef.current = nextScope;
        setHiddenDraft(null);
        setHiddenTouchedScope(null);
      }
      setUrl(normalized);
      const info = await probeRelay(normalized);
      setPreview(info);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setLocalError(
        /fetch|network|load failed/i.test(msg)
          ? "无法访问该中继地址，请检查域名与网络后重试。"
          : msg.replace(/^Error:\s*/, ""),
      );
    } finally {
      setBusy(null);
    }
  }

  async function doConnect() {
    if (busy || online || connecting || !url.trim()) return;
    setBusy("connect");
    setLocalError("");
    try {
      const trimmed = url.trim();
      const parsed = /^pigeon:\/\/relay\?/i.test(trimmed) ? parseRelayInvite(trimmed) : null;
      const targetRaw = parsed ? parsed.url : trimmed;
      const normalized = normalizeRelayUrl(targetRaw);
      const nextScope = canonicalRelayScope(normalized);
      const effectiveSecret = parsed
        ? parsed.secret
        : secretScopeUrl === nextScope
          ? secret.trim()
          : "";
      const storedHidden = getRelayHiddenForUrl ? getRelayHiddenForUrl(normalized) : false;
      const userTouchedThisScope = hiddenTouchedScope === nextScope;
      const effectiveHidden =
        hiddenDraft && hiddenDraft.scope === nextScope && hiddenDraft.opGen === toggleOpGenRef.current
          ? hiddenDraft.value
          : storedHidden;
      currentScopeRef.current = nextScope;
      setUrl(normalized);
      setSecret(effectiveSecret);
      setSecretScopeUrl(nextScope);
      // P1-04: 仅当用户主动修改过本中继的隐藏复选框时才传递显式 { hidden } 覆盖服务端偏好；
      // 未交互时省略 opts（store.tsx 会对本地已保存 hidden:true 的地址继续自动发 discoverable:false 保零暴露，否则省略 discoverable）。
      const effCorrupted = parsed?.corruptedIdentity || corruptedIdentityMsg;
      if (parsed?.corruptedIdentity && !corruptedIdentityMsg) {
        setCorruptedIdentityMsg(parsed.corruptedIdentity);
      }
      if (effCorrupted && !confirmConnectWithoutIdentity) {
        throw new Error(`${effCorrupted}。请让好友重新分享完整链接，或勾选下方确认仅连接中继。`);
      }
      const effectiveInviterFpr = parsed?.inviterFpr ?? invitePeerInfo?.fpr;
      const effectiveBundleHash = parsed?.bundleHash ?? invitePeerInfo?.bundleHash;
      const myNormFpr = identity?.fingerprint?.replace(/\s+/g, "").toLowerCase();
      if (effectiveInviterFpr && myNormFpr && effectiveInviterFpr.toLowerCase() === myNormFpr) {
        throw new Error("这是你自己的邀请链接，请使用好友发来的链接。");
      }
      if (effectiveInviterFpr) {
        launchInviteVerification({
          url: normalized,
          secret: effectiveSecret,
          inviterFpr: effectiveInviterFpr,
          bundleHash: effectiveBundleHash,
          ...(userTouchedThisScope ? { hidden: effectiveHidden } : {}),
        });
      } else if (userTouchedThisScope) {
        connectRelay(normalized, effectiveSecret, { hidden: effectiveHidden });
      } else {
        connectRelay(normalized, effectiveSecret);
      }
    } catch (e) {
      const msg = String(e).replace(/^Error:\s*/, "");
      setLocalError(msg);
      toast(msg, "error");
    } finally {
      setBusy(null);
    }
  }

  async function launchUrl(targetUrl: string, label: string) {
    try {
      await openExternalUrl(targetUrl);
    } catch {
      toast(`无法自动打开${label}，请复制链接在浏览器中打开`, "error");
    }
  }

  // 仅在展开二维码卡片且勾选「附带我的指纹与密钥束防篡改摘要」时才附加 f/bh，避免未展开时复制纯中继链接意外泄露个人指纹
  const attachIdentityInInvite = showQrInvite && includeMyIdentityInQr && Boolean(identity?.fingerprint);
  let relayInvite = "";
  if (online && relayUrl) {
    try {
      relayInvite = buildRelayInvite({
        url: relayUrl,
        secret: relaySecret,
        name: relayServerName,
        ...(attachIdentityInInvite && identity?.fingerprint
          ? {
              inviterFpr: identity.fingerprint,
              ...(myBundleHash ? { bundleHash: myBundleHash } : {}),
            }
          : {}),
      });
    } catch {
      relayInvite = "";
    }
  }

  const qrSvg = useMemo(() => {
    if (!showQrInvite || !relayInvite) return null;
    try {
      return qrMatrixToSvgPath(encodeQrMatrix(relayInvite));
    } catch {
      return null;
    }
  }, [showQrInvite, relayInvite]);

  const currentScopeUrl = canonicalRelayScope(url);
  const effectivePreConnectHidden =
    hiddenDraft && hiddenDraft.scope === currentScopeUrl
      ? hiddenDraft.value
      : currentScopeUrl && getRelayHiddenForUrl
        ? getRelayHiddenForUrl(currentScopeUrl)
        : false;
  const effectiveHiddenChecked = online
    ? (relayServerHidden ?? relayHidden)
    : connecting
      ? relayHidden
      : effectivePreConnectHidden;

  async function toggleHidden(nextHidden: boolean) {
    setLocalError("");
    if (online) {
      if (!setRelayHidden) return;
      await setRelayHidden(nextHidden, relayUrl);
      return;
    }
    const targetRaw = url.trim();
    if (!targetRaw) {
      setLocalError("请先输入中继地址，再设置此中继的隐藏偏好");
      return;
    }
    let normalized: string;
    try {
      const parsed = /^pigeon:\/\/relay\?/i.test(targetRaw) ? parseRelayInvite(targetRaw) : null;
      normalized = normalizeRelayUrl(parsed ? parsed.url : targetRaw);
    } catch (e) {
      setLocalError(String(e).replace(/^Error:\s*/, ""));
      return;
    }
    const opGen = ++toggleOpGenRef.current;
    currentScopeRef.current = normalized;
    setHiddenTouchedScope(normalized);
    setHiddenDraft({ scope: normalized, value: nextHidden, opGen });
    if (setRelayHidden) {
      await setRelayHidden(nextHidden, normalized);
      // 仅当操作代次与当前规范化中继地址均未变化时才清理临时草稿，并回到 store 权威状态（P1-1）
      if (toggleOpGenRef.current !== opGen || currentScopeRef.current !== normalized) {
        return;
      }
      setHiddenDraft((prev) => (prev && prev.opGen === opGen ? null : prev));
    }
  }

  const displayError = localError || (!online ? relayError ?? "" : "");

  const modalFooter =
    tab === "connect" ? (
      online || connecting ? (
        <button
          type="button"
          className={secondaryBtnCls + " w-full justify-center text-danger hover:bg-blush"}
          onClick={handleDisconnectOrCancel}
        >
          {online ? "断开连接" : "取消连接"}
        </button>
      ) : (
        <div className="button-row">
          <button
            type="button"
            className={secondaryBtnCls}
            disabled={busy !== null || !url.trim()}
            onClick={() => void doProbe()}
          >
            {busy === "probe" ? <Spinner /> : <Icon name="globe" size={15} />}
            {busy === "probe" ? "探测中…" : "探测中继"}
          </button>
          <button
            type="submit"
            form={connectFormId}
            className={primaryBtnCls + " justify-center"}
            disabled={
              busy !== null ||
              relayVisibilityBusy ||
              !url.trim() ||
              Boolean(corruptedIdentityMsg && !confirmConnectWithoutIdentity)
            }
          >
            <Icon name="link" size={15} />
            连接私人中继
          </button>
        </div>
      )
    ) : !invalidFpr ? (
      <button
        type="button"
        className={primaryBtnCls + " w-full justify-center"}
        onClick={() => {
          setSecret(deploySecret);
          setLocalError("");
          setPreview(null);
          setTab("connect");
          setTimeout(() => urlInputRef.current?.focus(), 0);
        }}
      >
        <Icon name="link" size={16} />
        部署好了，去连接中继
      </button>
    ) : undefined;

  const initialSecret = relayUrl ? relaySecret : "";
  const connectDirty = !online && !connecting && (url.trim() !== relayUrl.trim() || secret !== initialSecret);
  const deployDirty =
    relayName !== "密鸽私人中继" ||
    deploySecret !== initialDeploySecret ||
    restricted ||
    extraFprs.trim() !== "";
  const isDirty = connectDirty || deployDirty;

  if (invitation !== undefined) {
    return (
      <InvitationStep
        result={invitation}
        suspended={suspended}
        onClose={handleClose}
        onStartChat={
          onStartChat
            ? (contactId) => {
                cancelActiveInvite();
                onStartChat(contactId);
              }
            : undefined
        }
        onBack={handleBackFromInvitation}
        onRetry={handleRetryInvitation}
      />
    );
  }

  return (
    <Modal title="私人中继（推荐）" onClose={handleClose} dirty={isDirty} suspended={suspended} footer={modalFooter} width={580}>
      <div className="tabs mb-4" role="tablist" aria-label="私人中继操作" onKeyDown={handleTabKey}>
        <button
          ref={connectTabRef}
          type="button"
          role="tab"
          id={`${id}-connect-tab`}
          aria-controls={`${id}-connect`}
          aria-selected={tab === "connect"}
          tabIndex={tab === "connect" ? 0 : -1}
          className="flex items-center justify-center gap-1.5"
          onClick={() => selectTab("connect")}
        >
          <Icon name="globe" size={16} />
          连接私人中继
          {online && <span className="dot" data-status="online" aria-hidden="true" />}
        </button>
        <button
          ref={deployTabRef}
          type="button"
          role="tab"
          id={`${id}-deploy-tab`}
          aria-controls={`${id}-deploy`}
          aria-selected={tab === "deploy"}
          tabIndex={tab === "deploy" ? 0 : -1}
          className="flex items-center justify-center gap-1.5"
          onClick={() => selectTab("deploy")}
        >
          <Icon name="cloud" size={16} />
          部署 Workers 中继（推荐）
        </button>
      </div>

      <div role="tabpanel" id={`${id}-connect`} aria-labelledby={`${id}-connect-tab`} hidden={tab !== "connect"}>
        <form
          id={connectFormId}
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void doConnect();
          }}
        >
          <div
            data-testid="relay-status-banner"
            data-status={displayState}
            className={
              "flex items-center gap-2 rounded-lg px-4 py-3 text-[13px] " +
              (online
                ? "bg-sage text-safe"
                : connecting
                  ? "bg-peach text-clay"
                  : hasError
                    ? "bg-blush text-danger"
                    : "bg-linen text-body")
            }
          >
            <span className="dot" data-status={displayState} />
            <span className="min-w-0 flex-1 truncate" role="status">
              {online
                ? `已连接：${relayServerName || relayUrl}`
                : connecting
                  ? "正在连接…"
                  : hasError
                    ? "连接失败，请检查地址、口令或网络后重连"
                    : "未连接私人中继"}
            </span>
            {online && relayInvite && (
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  className={secondaryBtnCls + " px-2.5 py-1 text-xs"}
                  aria-expanded={showQrInvite}
                  onClick={() => setShowQrInvite((v) => !v)}
                >
                  {showQrInvite ? "收起二维码" : "邀请二维码"}
                </button>
                <CopyButton text={relayInvite} label="复制中继邀请链接" title="复制 pigeon://relay 邀请链接发给好友" />
              </div>
            )}
          </div>

          {online && showQrInvite && (
            <div
              className="rounded-xl border border-line bg-paper p-3.5 space-y-3"
              data-testid={qrSvg ? "relay-qr-card" : "relay-qr-overflow"}
            >
              {qrSvg ? (
                <div className="flex flex-col sm:flex-row items-center gap-4">
                  <svg
                    role="img"
                    aria-label="私人中继配网二维码"
                    viewBox={`0 0 ${qrSvg.viewBoxSize} ${qrSvg.viewBoxSize}`}
                    width={208}
                    height={208}
                    className="qr-code-svg shrink-0 rounded-lg p-2 border border-line"
                  >
                    <rect width="100%" height="100%" fill="var(--qr-quiet-zone)" />
                    <path d={qrSvg.pathD} fill="#141413" />
                  </svg>
                  <div className="min-w-0 flex-1 space-y-2 text-xs text-body">
                    <div className="font-semibold text-ink">本机离线生成 · 配网邀请二维码</div>
                    <p className="leading-5 text-muted">
                      扫码或在「私人中继 / 加入房间」粘贴邀请链接，即可自动配置中继地址与口令，绝不经由任何第三方二维码服务。
                    </p>
                  </div>
                </div>
              ) : (
                <p className="hint text-clay">
                  当前邀请链接超出二维码容量上限，请直接复制中继邀请链接，或关闭下方附带指纹与密钥束摘要开关。
                </p>
              )}
              <Switch
                label="附带我的指纹与密钥束防篡改摘要"
                description={
                  myBundleHash
                    ? "开启后将同时更新二维码与复制链接；对方接入后按长期身份摘要防篡改核验并自动添加你。"
                    : "当前会话尚未生成密钥束防篡改摘要，开启后仅附带你的长期指纹，不包含摘要字段。"
                }
                checked={includeMyIdentityInQr}
                onChange={setIncludeMyIdentityInQr}
              />
            </div>
          )}

          {online && returnTo && (
            <p className="hint">关闭此窗口即可返回「{returnTo}」，继续编辑已保留的草稿。</p>
          )}
          {online && !returnTo && (
            <RelayConnectedGuide
              directoryEnabled={relayDirectoryEnabled}
              fingerprint={identity?.fingerprint}
              inviteExpanded={showQrInvite}
              onBrowseDirectory={() => {
                if (onOpenDirectory && !isDirty) onOpenDirectory();
                else toast("请关闭此窗口后，在「添加联系人」中浏览同中继成员", "info");
              }}
              onLookupFingerprint={() => {
                if (onOpenFingerprintLookup && !isDirty) onOpenFingerprintLookup();
                else toast("请关闭此窗口后，在「添加联系人 → 按指纹查找」中添加", "info");
              }}
              onInviteFriends={() => setShowQrInvite((v) => !v)}
            />
          )}

          {!online && <RelayMetadataNotice />}

          {online && (
            <div className="rounded-xl border border-line bg-linen/60 px-3.5 py-2.5 text-xs space-y-2" data-testid="relay-capacity-card">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-ink">中继队列水位与大文件旁路</span>
                <div className="flex items-center gap-2">
                  <span
                    className={
                      relayBlobBypass?.enabled && relayBlobBypass.maxBytes > 0
                        ? "rounded-full bg-sage px-2 py-0.5 text-[0.75rem] font-medium text-safe"
                        : "rounded-full bg-paper px-2 py-0.5 text-[0.75rem] text-muted border border-line"
                    }
                  >
                    {relayBlobBypass?.enabled && relayBlobBypass.maxBytes > 0
                      ? `大对象旁路已启用（上限 ${formatFileSize(relayBlobBypass.maxBytes)}）`
                      : "未启用 R2/磁盘旁路（自动走 192 KiB 分片）"}
                  </span>
                  {refreshRelayQueueStats && (
                    <button
                      type="button"
                      className="quiet-action text-[0.75rem] px-1.5 py-0.5"
                      disabled={refreshingStats}
                      onClick={async () => {
                        setRefreshingStats(true);
                        setStatsRefreshError(null);
                        try {
                          const fresh = await refreshRelayQueueStats();
                          if (!fresh) {
                            setStatsRefreshError("刷新水位超时或中继暂不支持查询，以下为上次缓存数据（可能已陈旧）");
                          }
                        } catch {
                          setStatsRefreshError("刷新水位失败，以下为上次缓存数据（可能已陈旧）");
                        } finally {
                          setRefreshingStats(false);
                        }
                      }}
                    >
                      {refreshingStats ? "刷新中…" : "刷新水位"}
                    </button>
                  )}
                </div>
              </div>
              {relayQueueStats && (() => {
                const countPct = Math.min(100, Math.round((relayQueueStats.count / Math.max(1, relayQueueStats.maxCount)) * 100));
                const unlimitedBytes = relayQueueStats.maxBytes <= 0;
                const bytePct = unlimitedBytes
                  ? 0
                  : Math.min(100, Math.round((relayQueueStats.bytes / relayQueueStats.maxBytes) * 100));
                const maxPct = Math.max(countPct, bytePct);
                return (
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-muted tabular-nums">
                      <span>
                        离线队列：{relayQueueStats.count} / {relayQueueStats.maxCount} 条（{countPct}%）
                      </span>
                      <span>
                        体积：{formatFileSize(relayQueueStats.bytes)} /{" "}
                        {unlimitedBytes ? "无上限" : `${formatFileSize(relayQueueStats.maxBytes)}（${bytePct}%）`}
                      </span>
                    </div>
                    <div
                      className="attachment-progress"
                      role="progressbar"
                      aria-label="中继离线队列水位"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={maxPct}
                    >
                      <div
                        className="attachment-progress-bar"
                        style={{
                          width: `${maxPct}%`,
                          ...(maxPct >= 90
                            ? { background: "var(--color-danger)" }
                            : maxPct >= 70
                              ? { background: "var(--color-clay)" }
                              : {}),
                        }}
                      />
                    </div>
                    {relayQueueStatsUpdatedAt ? (
                      <div className="text-[0.75rem] text-muted tabular-nums">
                        {statsRefreshError ? "上次采样（陈旧）：" : "最近采样："}
                        {new Date(relayQueueStatsUpdatedAt).toLocaleTimeString("zh-CN", { hour12: false })}
                      </div>
                    ) : (
                      <div className="text-[0.75rem] text-muted">
                        采样时间未知（缓存快照）
                      </div>
                    )}
                  </div>
                );
              })()}
              {statsRefreshError && (
                <p className="text-[0.75rem] text-clay" role="status">
                  {statsRefreshError}
                </p>
              )}
            </div>
          )}

          {displayError && (
            <p className="error" role="alert">
              {displayError}
            </p>
          )}

          <Field
            label="中继地址或邀请链接"
            hint="支持 pigeon://relay?… 邀请链接、https://xxx.workers.dev 或 wss://…"
          >
            <input
              ref={urlInputRef}
              className={inputCls}
              autoComplete="off"
              autoCapitalize="none"
              inputMode="url"
              spellCheck={false}
              value={url}
              onChange={(e) => changeUrl(e.target.value)}
              placeholder="pigeon://relay?… 或 https://pigeon-relay.xxx.workers.dev"
              disabled={online || connecting}
            />
          </Field>

          {(inviteName || invitePeerInfo) && (
            <p className="-mt-2 text-xs text-safe">
              {inviteName && <>已识别中继邀请：<strong>{inviteName}</strong></>}
              {invitePeerInfo && (
                <span className="ml-2 font-mono">
                  邀请人指纹 {invitePeerInfo.fpr.slice(0, 12)}…
                  {invitePeerInfo.bundleHash ? "（含密钥束防篡改摘要）" : ""}
                </span>
              )}
            </p>
          )}

          {corruptedIdentityMsg && (
            <div className="rounded-xl border border-danger/30 bg-blush/50 p-3 text-xs text-ink space-y-2" role="alert">
              <p className="font-medium text-danger">{corruptedIdentityMsg}</p>
              <p className="text-body">
                为防止跳过邀请人身份核验，请让好友重新分享完整链接；若确认只需连接该中继地址，请先勾选下方确认。
              </p>
              <label className="confirm-checkbox-row flex items-center gap-2 text-xs text-ink">
                <input
                  type="checkbox"
                  checked={confirmConnectWithoutIdentity}
                  onChange={(e) => {
                    setConfirmConnectWithoutIdentity(e.target.checked);
                    setLocalError("");
                  }}
                />
                我已知晓邀请人信息损坏，仅连接该中继地址（不核验邀请人）
              </label>
            </div>
          )}

          <details
            className="tech-details"
            open={advancedOpen}
            onToggle={(e) => setAdvancedOpen((e.currentTarget as HTMLDetailsElement).open)}
          >
            <summary>高级连接选项</summary>
          <Field label="中继注册口令 RELAY_SECRET（可选）" hint="Workers 中继填入部署时设置的口令；开放或自建 Rust 中继可留空">
            <div className="flex items-center gap-2">
              <input
                type={showSecret ? "text" : "password"}
                className={inputCls + " flex-1 font-mono"}
                autoComplete="off"
                value={secret}
                onChange={(e) => {
                  setSecret(e.target.value);
                  setSecretScopeUrl(canonicalRelayScope(url));
                  setLocalError("");
                }}
                placeholder="留空表示免口令接入"
                disabled={online || connecting}
              />
              <button
                type="button"
                className={secondaryBtnCls + " shrink-0 px-3"}
                aria-label={showSecret ? "隐藏口令" : "显示口令"}
                aria-pressed={showSecret}
                onClick={() => setShowSecret((v) => !v)}
              >
                <Icon name={showSecret ? "eyeOff" : "eye"} size={16} />
              </button>
            </div>
          </Field>

          </details>
          <div className="rounded-xl bg-linen/70 px-3.5 py-3 ring-1 ring-line">
            <Switch
              label="不在同中继成员列表中显示我"
              description="已拿到你完整指纹的好友仍可通过指纹添加你。"
              checked={effectiveHiddenChecked}
              disabled={relayVisibilityBusy || connecting || (!online && !url.trim())}
              onChange={(next) => void toggleHidden(next)}
            />
            <div className="mt-2 flex flex-wrap items-center justify-end gap-2">
              {relayVisibilityBusy ? (
                <span className="inline-flex items-center gap-1.5 text-[0.75rem] text-clay">
                  <Spinner />等待中继确认…
                </span>
              ) : online ? (
                relayDirectoryEnabled === false ? (
                  <span className="rounded-full bg-peach px-2.5 py-0.5 text-[0.75rem] text-clay">
                    此中继已关闭成员目录
                  </span>
                ) : relayServerHidden === true ? (
                  <span className="rounded-full bg-sage px-2.5 py-0.5 text-[0.75rem] text-safe">
                    已在此中继隐藏
                  </span>
                ) : relayServerHidden === false ? (
                  <span className="rounded-full bg-surface px-2.5 py-0.5 text-[0.75rem] text-body ring-1 ring-line">
                    同中继成员可见
                  </span>
                ) : (
                  <span className="text-[0.75rem] text-muted">服务端未上报可见性</span>
                )
              ) : currentScopeUrl && effectiveHiddenChecked ? (
                <span className="rounded-full bg-sage px-2.5 py-0.5 text-[0.75rem] text-safe">
                  连接时即隐藏
                </span>
              ) : null}
            </div>
          </div>

          {preview && (
            <div className="room-preview" role="status">
              <div className="flex flex-wrap items-center gap-2">
                <strong>{preview.serverName}</strong>
                {preview.runtime === "cloudflare-workers" && <span className="role-badge role-owner">Workers</span>}
              </div>
              <p>
                {preview.requiresSecret ? "需要注册口令（RELAY_SECRET）" : "无需口令"}
                {preview.limits ? ` · 单群上限 ${preview.limits.maxGroupMembers} 人` : ""}
                {preview.directoryEnabled === false ? " · 已关闭成员目录" : preview.directoryEnabled === true ? " · 已开启成员目录" : ""}
              </p>
            </div>
          )}

          <div className="rounded-lg bg-linen px-4 py-3 text-[12px] leading-5 text-body ring-1 ring-line">
            <p className="mb-1 font-medium text-body">为什么推荐 Cloudflare Workers 私人中继？</p>
            1 个 Cloudflare Worker 就能承载你的<strong>全部私聊与多个群组</strong>（应用层不限群数，受平台配额约束），无需自备 VPS，支持离线 7 天暂存与显式 ACK 防丢包。中继只转发端到端密文，永远无法读取消息内容。
            <div className="mt-2">
              <button
                type="button"
                className="quiet-action text-clay"
                onClick={() => selectTab("deploy")}
              >
                还没有私人中继？前往部署 Workers 中继 →
              </button>
            </div>
          </div>
        </form>
      </div>

      <div role="tabpanel" id={`${id}-deploy`} aria-labelledby={`${id}-deploy-tab`} hidden={tab !== "deploy"}>
        <div className="flex flex-col gap-4">
          <p className="hint text-balance">
            <strong>1 个 Cloudflare Worker = 全部私聊 + 多个群聊</strong>（应用层不限群数，受平台配额约束），无需自备服务器或外置数据库（内置 SQLite Durable Object）。
          </p>

          <section className="deploy-step flex flex-col gap-3.5">
            <div className="deploy-step-head mb-0">
              <span className="deploy-step-num" aria-hidden="true">1</span>
              <h3>配置中继名称与访问控制</h3>
            </div>
            <Field label="中继显示名称 RELAY_NAME">
              <input
                className={inputCls}
                value={relayName}
                maxLength={64}
                placeholder="密鸽私人中继"
                onChange={(e) => setRelayName(e.target.value)}
              />
            </Field>
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="field-label">注册口令 <code>RELAY_SECRET</code></span>
                <button type="button" className="quiet-action" onClick={() => setDeploySecret(generateRoomSecret())}>
                  <Icon name="refresh" size={14} />重新生成
                </button>
              </div>
              <div className="secret-line" role="group" aria-label="中继注册口令">
                <code>{deploySecret}</code>
                <CopyButton iconOnly text={deploySecret} title="复制中继注册口令" />
              </div>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-[13px]">
              <input type="checkbox" checked={restricted} onChange={(e) => setRestricted(e.target.checked)} />
              将本机 PGP 指纹加入白名单（ALLOWED_FPRS）
            </label>
            {restricted && (
              <Field label="其他允许接入的 PGP 指纹" hint="留空时仅允许本机身份接入；支持逗号或换行分隔。">
                <textarea
                  className={inputCls + " resize-none font-mono"}
                  value={extraFprs}
                  placeholder="每行一条，或用逗号分隔"
                  onChange={(e) => setExtraFprs(e.target.value)}
                />
              </Field>
            )}
          </section>

          <section className="deploy-step flex flex-col gap-3">
            <div className="deploy-step-head mb-0">
              <span className="deploy-step-num" aria-hidden="true">2</span>
              <h3>一键部署到 Cloudflare Workers</h3>
            </div>
            {invalidFpr ? (
              <p className="error" role="alert">请检查白名单，每条指纹应含 40 或 64 位十六进制字符。</p>
            ) : (
              <>
                <p className="text-[13px] leading-6 text-body">
                  选择下方按钮将自动克隆独立的 <code>pigeon-relay/cloudflare</code> 模板并创建 Worker。部署后在 Cloudflare 的 <strong>Settings → Variables and Secrets</strong> 填入下方变量，并将 <code>RELAY_SECRET</code> 设为加密 Secret。
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className={secondaryBtnCls}
                    onClick={() => void launchUrl(deployUrl, "Cloudflare 一键部署页")}
                  >
                    <Icon name="cloud" size={16} />
                    一键部署到 Cloudflare Workers
                    <Icon name="externalLink" size={14} />
                  </button>
                  <CopyButton text={deployUrl} label="复制部署链接" />
                </div>
                <div className="code-pane">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-xs text-body">
                      <Icon name="key" size={15} />需填入的中继变量
                    </span>
                    <CopyButton text={envBlock} label="复制全部" />
                  </div>
                  <pre>{envBlock}</pre>
                </div>
                <details className="deploy-details">
                  <summary>进阶：本地命令行（Wrangler CLI）部署命令</summary>
                  <div className="code-pane mt-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-2 text-xs text-body">
                        <Icon name="terminal" size={15} />Wrangler 命令
                      </span>
                      <CopyButton text={cliSnippet} label="复制命令" />
                    </div>
                    <pre>{cliSnippet}</pre>
                  </div>
                </details>
              </>
            )}
          </section>

          <details className="deploy-details rounded-lg bg-linen px-4 py-3 text-[12px] leading-5 text-body ring-1 ring-line">
            <summary className="cursor-pointer font-medium text-body">
              进阶：自建 Rust pigeon-relay（VPS / Docker）
            </summary>
            <p className="mt-2">
              如果你已有自己的 Linux VPS 或 NAS，也可以用仓库中的 <code>pigeon-relay/</code> 运行 Rust 单二进制或 Docker 容器（详见 <code>pigeon-relay/README.md</code>），配合 Nginx/Caddy 开启 <code>wss://</code> 后在「连接私人中继」填入地址即可，口令留空。
            </p>
          </details>
        </div>
      </div>
    </Modal>
  );
}
