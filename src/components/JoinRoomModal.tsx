import React, { useEffect, useId, useRef, useState } from "react";
import { InvitationStep } from "./InvitationStep";
import { useStore, type InviteResult } from "../lib/store";
import { normalizeRelayUrl, type RelayHealthInfo } from "../lib/relay";
import { parseRelayInvite, parseRoomInvite, type ParsedRoomInvite } from "../lib/roomInvite";
import type { RoomHealthInfo } from "../lib/types";
import { Field, Icon, Modal, Spinner, transportLabel } from "./common";

interface JoinRoomProps {
  initial?: Partial<ParsedRoomInvite> & { note?: string };
  suspended?: boolean;
  onClose: () => void;
  onStartChat?: (contactId: number) => void;
}

export default function JoinRoomModal({ initial = {}, suspended = false, onClose, onStartChat }: JoinRoomProps) {
  const {
    identity,
    probeRelay,
    probeRoom,
    joinRoomEndpoint,
    connectRelay,
    cancelInviteVerification,
    verifyRelayInviter,
    relayStatus,
    relayUrl,
  } = useStore();
  const [invitation, setInvitation] = useState<InviteResult | null>();
  const inviteTaskSeqRef = useRef(0);
  const inviteTaskIdRef = useRef<string | null>(null);
  const lastInviteAttemptRef = useRef<{
    url: string;
    secret: string;
    inviterFpr: string;
    bundleHash?: string;
  } | null>(null);

  const formId = useId();
  const [address, setAddress] = useState(initial.url ?? "");
  const [secret, setSecret] = useState(initial.secret ?? "");
  const [secretSource, setSecretSource] = useState<"none" | "invite" | "manual">(
    initial.secret?.trim() ? "invite" : "none",
  );
  const [advancedOpen, setAdvancedOpen] = useState(!initial.secret?.trim());
  const [alias, setAlias] = useState(initial.name ?? "");
  const [note, setNote] = useState(initial.note ?? "");
  const [expectedPeerFpr, setExpectedPeerFpr] = useState(initial.peer ?? "");
  const [relayInviterFpr, setRelayInviterFpr] = useState("");
  const [relayExpectedBundleHash, setRelayExpectedBundleHash] = useState("");
  const [corruptedIdentityMsg, setCorruptedIdentityMsg] = useState("");
  const [confirmConnectWithoutIdentity, setConfirmConnectWithoutIdentity] = useState(false);
  const [inviteUrl, setInviteUrl] = useState(initial.url ?? "");
  const [isRelayInvite, setIsRelayInvite] = useState(false);
  const [preview, setPreview] = useState<RoomHealthInfo>();
  const [relayPreview, setRelayPreview] = useState<RelayHealthInfo>();
  const [busy, setBusy] = useState<"probe" | "join" | null>(null);
  const [error, setError] = useState("");

  function cancelActiveInvite() {
    const tid = inviteTaskIdRef.current;
    inviteTaskIdRef.current = null;
    if (tid) cancelInviteVerification?.(tid);
  }

  useEffect(() => {
    return () => {
      const tid = inviteTaskIdRef.current;
      inviteTaskIdRef.current = null;
      if (tid) cancelInviteVerification?.(tid);
    };
  }, [cancelInviteVerification]);

  function handleClose() {
    cancelActiveInvite();
    onClose();
  }

  function handleBackFromInvitation() {
    cancelActiveInvite();
    setInvitation(undefined);
    setError("");
  }

  function launchInviteVerification(attempt: {
    url: string;
    secret: string;
    inviterFpr: string;
    bundleHash?: string;
  }) {
    cancelActiveInvite();
    const taskId = `join_inv_${++inviteTaskSeqRef.current}_${Date.now()}`;
    inviteTaskIdRef.current = taskId;
    lastInviteAttemptRef.current = attempt;
    setInvitation(null);
    const onInviteResult = (res: InviteResult) => {
      if (inviteTaskIdRef.current !== taskId || res.taskId !== taskId) return;
      setInvitation(res);
    };
    const normalizedWsUrl = normalizeRelayUrl(attempt.url);
    const alreadySameOnline =
      relayStatus === "online" &&
      relayUrl &&
      normalizeRelayUrl(relayUrl, { allowInsecure: true }) === normalizedWsUrl;
    if (alreadySameOnline && verifyRelayInviter) {
      const started = verifyRelayInviter({
        url: normalizedWsUrl,
        inviterFpr: attempt.inviterFpr,
        ...(attempt.bundleHash ? { expectedBundleHash: attempt.bundleHash } : {}),
        taskId,
        onInviteResult,
      });
      if (started) return;
    }
    connectRelay(normalizedWsUrl, attempt.secret, {
      inviterFpr: attempt.inviterFpr,
      ...(attempt.bundleHash ? { expectedBundleHash: attempt.bundleHash } : {}),
      taskId,
      onInviteResult,
    });
  }

  function handleRetryInvitation() {
    const attempt = lastInviteAttemptRef.current;
    if (!attempt) {
      handleBackFromInvitation();
      return;
    }
    launchInviteVerification(attempt);
  }

  function changeAddress(value: string) {
    cancelActiveInvite();
    setPreview(undefined);
    setRelayPreview(undefined);
    setError("");
    setCorruptedIdentityMsg("");
    setConfirmConnectWithoutIdentity(false);
    const trimmed = value.trim();
    if (/^pigeon:\/\/relay\?/i.test(trimmed)) {
      setAlias("");
      setSecret("");
      setSecretSource("none");
      setExpectedPeerFpr("");
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setInviteUrl("");
      setIsRelayInvite(true);
      try {
        const invite = parseRelayInvite(value);
        setAddress(invite.url);
        setInviteUrl(invite.url);
        setAlias(invite.name);
        setSecret(invite.secret);
        setSecretSource(invite.secret ? "invite" : "none");
        setAdvancedOpen(!invite.secret);
        setRelayInviterFpr(invite.inviterFpr ?? "");
        setRelayExpectedBundleHash(invite.bundleHash ?? "");
        setCorruptedIdentityMsg(invite.corruptedIdentity ?? "");
        return;
      } catch (err) {
        setAdvancedOpen(true);
        setError((err as Error).message);
      }
    } else if (/^pigeon:\/\/room\?/i.test(trimmed)) {
      setAlias("");
      setSecret("");
      setSecretSource("none");
      setExpectedPeerFpr("");
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setInviteUrl("");
      setIsRelayInvite(false);
      try {
        const invite = parseRoomInvite(value);
        setAddress(invite.url);
        setInviteUrl(invite.url);
        setAlias(invite.name);
        setSecret(invite.secret);
        setSecretSource(invite.secret ? "invite" : "none");
        setAdvancedOpen(true);
        setExpectedPeerFpr(invite.peer ?? "");
        return;
      } catch (err) {
        setAdvancedOpen(true);
        setError((err as Error).message);
      }
    } else if (inviteUrl && value !== inviteUrl) {
      setInviteUrl("");
      setAlias("");
      setSecret("");
      setSecretSource("none");
      setExpectedPeerFpr("");
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setIsRelayInvite(false);
      setAdvancedOpen(true);
    }
    setAddress(value);
  }

  async function connect(action: "probe" | "join") {
    if (busy || !address.trim()) return;
    setBusy(action);
    setError("");
    if (action === "probe") {
      setPreview(undefined);
      setRelayPreview(undefined);
    }
    try {
      const trimmed = address.trim();
      if (/^[a-z][\w+.-]*:\/\//i.test(trimmed) && !/^(?:https?|wss?|pigeon):\/\//i.test(trimmed)) {
        throw new Error("请粘贴密鸽邀请链接，或填写 HTTP(S)、WS(S) 地址。");
      }
      if (/^pigeon:\/\//i.test(trimmed) && !/^pigeon:\/\/(?:room|relay)\?/i.test(trimmed)) {
        throw new Error("邀请链接应以 pigeon://relay? 或 pigeon://room? 开头，请重新复制。");
      }
      const treatAsRelay = isRelayInvite || /^pigeon:\/\/relay\?/i.test(trimmed);
      if (treatAsRelay) {
        const parsedRelay = parseRelayInvite(trimmed);
        setAddress(parsedRelay.url);
        setIsRelayInvite(true);
        const effCorrupted = parsedRelay.corruptedIdentity || corruptedIdentityMsg;
        if (parsedRelay.corruptedIdentity && !corruptedIdentityMsg) {
          setCorruptedIdentityMsg(parsedRelay.corruptedIdentity);
        }
        if (action === "probe") {
          setRelayPreview(await probeRelay(parsedRelay.url));
        } else {
          if (effCorrupted && !confirmConnectWithoutIdentity) {
            throw new Error(`${effCorrupted}。请让好友重新分享完整链接，或勾选下方确认仅连接中继。`);
          }
          const effInviterFpr = parsedRelay.inviterFpr || relayInviterFpr || undefined;
          const effBundleHash = parsedRelay.bundleHash || relayExpectedBundleHash || undefined;
          const myNormFpr = identity?.fingerprint?.replace(/\s+/g, "").toLowerCase();
          if (effInviterFpr && myNormFpr && effInviterFpr.toLowerCase() === myNormFpr) {
            throw new Error("这是你自己的邀请链接，请使用好友发来的链接。");
          }
          const effSecret = secret.trim() || parsedRelay.secret;
          if (effInviterFpr) {
            launchInviteVerification({
              url: parsedRelay.url,
              secret: effSecret,
              inviterFpr: effInviterFpr,
              bundleHash: effBundleHash,
            });
          } else {
            connectRelay(normalizeRelayUrl(parsedRelay.url), effSecret);
            handleClose();
          }
        }
        return;
      }
      const parsedInvite = parseRoomInvite(trimmed);
      const url = parsedInvite.url;
      setAddress(url);
      if (action === "probe") {
        setPreview(await probeRoom(url));
      } else {
        await joinRoomEndpoint({
          url,
          secret,
          alias,
          expectedPeerFpr: parsedInvite.peer || expectedPeerFpr || undefined,
          note: note.trim() || undefined,
        });
        handleClose();
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setError(
        /fetch|network|load failed|unexpected token/i.test(message)
          ? isRelayInvite
            ? "无法访问该私人中继，请检查地址和网络后重试。"
            : "无法访问密鸽房间，请检查节点地址和网络后重试。"
          : message,
      );
    } finally {
      setBusy(null);
    }
  }

  const transport = preview?.transports.includes("ws") ? "ws" : "http";
  const showNote = !isRelayInvite && (!preview || preview.mode === "group");
  const isDirty = Boolean(
    (address.trim() && address.trim() !== (initial.url ?? "").trim()) ||
    (secret.trim() && secret.trim() !== (initial.secret ?? "").trim()) ||
    (note.trim() && note.trim() !== (initial.note ?? "").trim()),
  );
  const needsCorruptedConfirm = Boolean(isRelayInvite && corruptedIdentityMsg && !confirmConnectWithoutIdentity);
  const modalFooter = (
    <div className="button-row">
      {(!isRelayInvite || !inviteUrl) && (
        <button
          type="button"
          className="button secondary"
          onClick={() => connect("probe")}
          disabled={!address.trim() || !!busy}
        >
          {busy === "probe" ? <Spinner /> : <Icon name="globe" size={16} />}
          {busy === "probe" ? "探测中…" : isRelayInvite ? "探测中继" : "探测房间"}
        </button>
      )}
      <button
        type="submit"
        form={formId}
        className="button primary"
        disabled={
          !address.trim() ||
          !!busy ||
          needsCorruptedConfirm ||
          (isRelayInvite
            ? Boolean(relayPreview?.requiresSecret && !secret.trim())
            : Boolean(preview?.requiresSecret && !secret.trim()))
        }
      >
        {busy === "join" ? <Spinner /> : <Icon name={isRelayInvite ? "link" : "key"} size={16} />}
        {busy === "join"
          ? isRelayInvite
            ? "正在连接…"
            : "正在验证…"
          : isRelayInvite
            ? "连接私人中继"
            : preview?.joinApproval
              ? "提交入群申请"
              : "验证并加入"}
      </button>
    </div>
  );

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
    <Modal
      title={isRelayInvite ? "连接私人中继" : "接受邀请"}
      onClose={handleClose}
      suspended={suspended}
      dismissible={busy !== "join"}
      dirty={isDirty}
      footer={modalFooter}
      width={500}
    >
      <form
        id={formId}
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void connect("join");
        }}
      >
        <Field
          label={isRelayInvite ? "邀请链接或中继地址" : "邀请链接或房间地址"}
          hint="粘贴朋友发来的邀请链接即可识别。只有网址时，请选择要连接的类型。"
        >
          <input
            className="input"
            placeholder="pigeon://relay?… / pigeon://room?… / https://…"
            value={address}
            autoCapitalize="none"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            readOnly={!!busy}
            onChange={(event) => changeAddress(event.target.value)}
            required
          />
        </Field>
        {address.trim() && !inviteUrl && (
          <div className="tabs" role="group" aria-label="网址类型">
            <button
              type="button"
              aria-pressed={isRelayInvite}
              onClick={() => {
                setIsRelayInvite(true);
                setSecret("");
                setSecretSource("none");
                setPreview(undefined);
                setError("");
                setAdvancedOpen(true);
              }}
            >
              私人中继
            </button>
            <button
              type="button"
              aria-pressed={!isRelayInvite}
              onClick={() => {
                setIsRelayInvite(false);
                setSecret("");
                setSecretSource("none");
                setRelayPreview(undefined);
                setCorruptedIdentityMsg("");
                setConfirmConnectWithoutIdentity(false);
                setError("");
                setAdvancedOpen(true);
              }}
            >
              独立单房间
            </button>
          </div>
        )}
        {address.trim() && !isRelayInvite && !error && (
          <div className="room-preview" role="status">
            <strong>一次性高隔离房间（独立单房间）</strong>
            <p>只加入这一个独立部署的房间，房主管理成员。无需共享通讯录，换机不自动同步这里的历史。</p>
          </div>
        )}
        {isRelayInvite && !error && (
          <div className="room-preview" role="status">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{relayPreview?.serverName || alias || "私人中继邀请"}</strong>
              <span className="role-badge role-owner">推荐</span>
            </div>
            <p>
              {inviteUrl ? "私人中继邀请" : "私人中继地址"} · 长期联系人网络。好友自行添加，群主管理成员，支持离线暂存与换机同步。
              {secretSource === "invite"
                ? "（已自动填入注册口令）"
                : secretSource === "manual"
                  ? "（已手动填写注册口令）"
                  : "（未附带口令）"}
              {relayPreview ? ` · 单群上限 ${relayPreview.limits?.maxGroupMembers ?? 128} 人` : ""}
            </p>
            <p>中继可见连接地址、指纹、收发时间与密文大小，无法读取正文。请只连接可信地址。</p>
            {relayInviterFpr && (
              <p className="mt-1 font-mono text-xs text-safe">
                邀请人指纹：{relayInviterFpr.slice(0, 12)}…
                {relayExpectedBundleHash ? `（含防篡改摘要 ${relayExpectedBundleHash.slice(0, 8)}…）` : "（未附带防篡改摘要）"}
              </p>
            )}
          </div>
        )}
        {isRelayInvite && corruptedIdentityMsg && (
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
                  setError("");
                }}
              />
              我已知晓邀请人信息损坏，仅连接该中继地址（不核验邀请人）
            </label>
          </div>
        )}
        <details
          className="tech-details"
          open={advancedOpen}
          onToggle={(event) => setAdvancedOpen((event.currentTarget as HTMLDetailsElement).open)}
        >
          <summary>高级连接选项</summary>
          <Field
            label={
              isRelayInvite
                ? relayPreview?.requiresSecret
                  ? "中继口令 RELAY_SECRET（必填）"
                  : "中继口令 RELAY_SECRET（如有）"
                : preview?.requiresSecret
                  ? "房间口令（必填）"
                  : "房间口令（如有）"
            }
          >
            <input
              type="password"
              className="input font-mono"
              autoComplete="off"
              value={secret}
              required={isRelayInvite ? relayPreview?.requiresSecret : preview?.requiresSecret}
              readOnly={!!busy}
              onChange={(event) => {
                const nextVal = event.target.value;
                setSecret(nextVal);
                setSecretSource(nextVal.trim() ? "manual" : "none");
                setError("");
              }}
            />
          </Field>
        </details>
        {showNote && (
          <Field
            label="入群验证附言（可选，最多 120 字）"
            hint={
              preview?.joinApproval
                ? "该群聊已开启审批，附言将展示给群管理员用于核验身份。"
                : "若群聊开启了管理员审批，可填写你是谁以便快速通过。"
            }
          >
            <input
              className="input"
              maxLength={120}
              placeholder="例如：我是张三，项目组成员"
              value={note}
              readOnly={!!busy}
              onChange={(event) => setNote(event.target.value)}
            />
          </Field>
        )}
        {preview && !isRelayInvite && (
          <div className="room-preview" role="status">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{preview.roomName}</strong>
              {preview.joinApproval && <span className="role-badge role-owner">需管理员审批</span>}
            </div>
            <p>
              {preview.mode === "dm" ? "私聊，限 2 人" : "群聊"} · {preview.requiresSecret ? "需要口令" : "免口令"}
            </p>
            <span className="channel" data-transport={transport}>
              <Icon name="globe" size={15} />
              {transportLabel(transport)}（{transport === "ws" ? "WS 实时" : "HTTP 同步"}）
            </span>
          </div>
        )}
        <p className="hint">
          {isRelayInvite
            ? relayInviterFpr && !corruptedIdentityMsg
              ? "连接后会自动核验邀请人的公钥与签名。请与好友核对安全码。"
              : corruptedIdentityMsg
                ? "当前链接缺少完整邀请人核验信息，勾选确认后仅连接私人中继，不会自动添加好友。"
                : "连接后仅接入该私人中继，不会自动添加好友；如需加好友请让对方分享带身份信息的邀请链接。"
            : "加入时，密鸽会用本机私钥签名验证身份，并与房间成员交换公钥。"}
        </p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Modal>
  );
}
