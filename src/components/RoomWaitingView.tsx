import React, { useEffect, useRef, useState } from "react";
import { useStore } from "../lib/store";
import { buildRoomInvite, parseRoomInvite } from "../lib/roomInvite";
import {
  fingerprintGroups,
  formatTime,
  type PendingJoinSummary,
  type RoomEndpoint,
  type RoomHealthInfo,
} from "../lib/types";
import {
  Avatar,
  BackButton,
  ConfirmDialog,
  CopyButton,
  Field,
  Icon,
  PigeonIcon,
  roomStatusLabel,
  transportLabel,
} from "./common";
import JoinRoomModal from "./JoinRoomModal";

export function InviteButton({
  endpoint,
  compact = false,
  secondary = false,
}: {
  endpoint: RoomEndpoint;
  compact?: boolean;
  secondary?: boolean;
}) {
  const { identity } = useStore();
  return (
    <CopyButton
      icon="link"
      text={() =>
        buildRoomInvite({
          url: endpoint.url,
          secret: endpoint.secret,
          name: endpoint.name,
          peer: endpoint.mode === "dm" ? identity?.fingerprint : undefined,
        })
      }
      label="复制邀请链接"
      title={endpoint.secret ? "复制邀请链接（含房间口令与预期指纹）" : "复制邀请链接"}
      className={compact ? "invite-compact" : secondary ? "button secondary" : "button primary"}
    />
  );
}

function EditEndpointPanel({
  endpoint,
  onDone,
  onSubModalOpenChange,
  requestCloseRef,
}: {
  endpoint: RoomEndpoint;
  onDone: () => void;
  onSubModalOpenChange?: (open: boolean) => void;
  requestCloseRef?: React.MutableRefObject<(() => void) | null>;
}) {
  const { probeRoom, updateRoomEndpoint } = useStore();
  const [url, setUrl] = useState(endpoint.url);
  const [secret, setSecret] = useState(endpoint.secret);
  const [name, setName] = useState(endpoint.name);
  const [showSecret, setShowSecret] = useState(false);
  const [preview, setPreview] = useState<RoomHealthInfo | null>(null);
  const [busy, setBusy] = useState<"probe" | "save" | null>(null);
  const [error, setError] = useState("");
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const isDirty = url !== endpoint.url || secret !== endpoint.secret || name !== endpoint.name;
  const onSubModalOpenChangeRef = useRef(onSubModalOpenChange);
  onSubModalOpenChangeRef.current = onSubModalOpenChange;
  useEffect(() => {
    onSubModalOpenChangeRef.current?.(confirmDiscard);
  }, [confirmDiscard]);
  useEffect(() => () => onSubModalOpenChangeRef.current?.(false), []);

  const requestClose = () => {
    if (busy) return;
    if (isDirty) {
      setConfirmDiscard(true);
      return;
    }
    onDone();
  };
  if (requestCloseRef) {
    requestCloseRef.current = requestClose;
  }
  useEffect(() => {
    return () => {
      if (requestCloseRef) requestCloseRef.current = null;
    };
  }, [requestCloseRef]);

  function handleUrlChange(value: string) {
    setPreview(null);
    setError("");
    if (/^pigeon:\/\/room\?/i.test(value.trim())) {
      try {
        const parsed = parseRoomInvite(value);
        setUrl(parsed.url);
        if (parsed.secret) setSecret(parsed.secret);
        if (parsed.name) setName(parsed.name);
        return;
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
    setUrl(value);
  }

  async function handleProbe() {
    if (busy || !url.trim()) return;
    setBusy("probe");
    setError("");
    setPreview(null);
    try {
      const targetUrl = /^pigeon:\/\/room\?/i.test(url.trim()) ? parseRoomInvite(url).url : url.trim();
      setUrl(targetUrl);
      setPreview(await probeRoom(targetUrl));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleSave(event: React.FormEvent) {
    event.preventDefault();
    if (busy || !url.trim()) return;
    setBusy("save");
    setError("");
    try {
      await updateRoomEndpoint(endpoint.id, { url, secret, name });
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  return (
    <form className="edit-endpoint-panel mt-3 flex flex-col gap-3" aria-label="编辑房间节点" onSubmit={(e) => void handleSave(e)}>
      <Field label="节点地址（可粘贴邀请链接自动填入）">
        <input
          className="input"
          value={url}
          autoCapitalize="none"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          disabled={!!busy}
          onChange={(e) => handleUrlChange(e.target.value)}
          required
        />
      </Field>
      <Field label="房间口令（ROOM_SECRET）">
        <div className="flex items-center gap-1.5">
          <input
            type={showSecret ? "text" : "password"}
            className="input font-mono"
            autoComplete="off"
            value={secret}
            disabled={!!busy}
            placeholder="留空则无口令"
            onChange={(e) => { setSecret(e.target.value); setError(""); }}
          />
          <button
            type="button"
            className="icon-button shrink-0"
            aria-label={showSecret ? "隐藏口令" : "显示口令"}
            title={showSecret ? "隐藏口令" : "显示口令"}
            onClick={() => setShowSecret((prev) => !prev)}
          >
            <Icon name={showSecret ? "eyeOff" : "eye"} size={17} />
          </button>
        </div>
      </Field>
      <Field label="房间名称">
        <input
          className="input"
          maxLength={64}
          value={name}
          disabled={!!busy}
          onChange={(e) => setName(e.target.value)}
        />
      </Field>
      {preview && (
        <div className="room-preview" role="status">
          <div className="flex flex-wrap items-center gap-2">
            <strong>{preview.roomName}</strong>
            {preview.joinApproval && <span className="role-badge role-owner">需管理员审批</span>}
          </div>
          <p className="mb-0">
            {preview.mode === "dm" ? "私聊，限 2 人" : "群聊"} · {preview.requiresSecret ? "需要口令" : "免口令"}
          </p>
        </div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="flex flex-wrap justify-between gap-2">
        <button type="button" className="button secondary" disabled={!url.trim() || !!busy} onClick={() => void handleProbe()}>
          <Icon name="globe" size={15} />{busy === "probe" ? "探测中…" : "探测房间"}
        </button>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="button secondary" disabled={!!busy} onClick={requestClose}>
            取消
          </button>
          <button type="submit" className="button primary" disabled={!url.trim() || !!busy}>
            {busy === "save" ? "保存中…" : "保存并重连"}
          </button>
        </div>
      </div>
      {confirmDiscard && (
        <ConfirmDialog
          title="放弃未保存的节点更改？"
          description="当前房间节点地址、口令或名称有未保存的编辑，关闭后这些更改将丢失。"
          action="放弃并关闭"
          onConfirm={async () => {
            setConfirmDiscard(false);
            onDone();
          }}
          onClose={() => setConfirmDiscard(false)}
        />
      )}
    </form>
  );
}

export function RoomInfo({
  endpoint,
  onRemoved,
  onSubModalOpenChange,
  primaryInvite = true,
}: {
  endpoint: RoomEndpoint;
  onRemoved?: () => void;
  onSubModalOpenChange?: (open: boolean) => void;
  primaryInvite?: boolean;
}) {
  const {
    roomRuntimes,
    reconnectRoomEndpoint,
    removeRoomEndpoint,
    fetchPendingJoins,
    approveRoomJoin,
    rejectRoomJoin,
    kickRoomMemberAction,
    setRoomMemberRoleAction,
    identity,
    contacts,
    toast,
  } = useStore();
  const [confirm, setConfirm] = useState<"leave" | "remove" | null>(null);
  const [kickTarget, setKickTarget] = useState<{ fpr: string; name: string } | null>(null);
  const [deleteHistory, setDeleteHistory] = useState(false);
  const [editing, setEditing] = useState(false);
  const [editConfirmOpen, setEditConfirmOpen] = useState(false);
  const editCloseRef = useRef<(() => void) | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingBusyFpr, setPendingBusyFpr] = useState<string | null>(null);
  const [pendingLoading, setPendingLoading] = useState(false);
  const [roleBusyFpr, setRoleBusyFpr] = useState<string | null>(null);
  const [pendingError, setPendingError] = useState("");
  const [localPending, setLocalPending] = useState<PendingJoinSummary[]>([]);

  const runtime = roomRuntimes[endpoint.id];
  const transport = runtime?.transport ?? endpoint.transport;
  const status = runtime?.status ?? "disconnected";
  const members = runtime?.members ?? [];
  const isGroup = endpoint.mode === "group";
  const myFpr = identity?.fingerprint ?? "";
  const myRole = isGroup
    ? runtime?.myRole ?? members.find((m) => m.fingerprint === myFpr)?.role
    : undefined;
  const isAdmin = isGroup && (myRole === "owner" || myRole === "admin");
  const pendingCount = runtime?.pendingJoinCount ?? localPending.length;
  const pendingList = runtime?.pendingJoins ?? localPending;

  async function refreshPending(silent = false) {
    if (!isAdmin || status !== "online") return;
    if (!silent) setPendingLoading(true);
    setPendingError("");
    try {
      const list = await fetchPendingJoins(endpoint.id);
      setLocalPending(list);
    } catch (err) {
      setPendingError(err instanceof Error ? err.message : String(err));
    } finally {
      if (!silent) setPendingLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin || status !== "online") return;
    let cancelled = false;
    setPendingLoading(true);
    setPendingError("");
    void fetchPendingJoins(endpoint.id)
      .then((list) => {
        if (!cancelled) setLocalPending(list);
      })
      .catch((err) => {
        if (!cancelled) setPendingError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setPendingLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [endpoint.id, fetchPendingJoins, isAdmin, status, runtime?.pendingJoinCount]);

  async function handleApprove(fpr: string, requestedAt: number) {
    setPendingBusyFpr(fpr);
    setPendingError("");
    try {
      await approveRoomJoin(endpoint.id, fpr, requestedAt);
      setLocalPending((prev) => prev.filter((p) => p.fingerprint !== fpr));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPendingError(msg);
      toast(msg, "error");
      if (/pending_conflict|刷新|版本/i.test(msg)) {
        void fetchPendingJoins(endpoint.id).then(setLocalPending).catch(() => {});
      }
    } finally {
      setPendingBusyFpr(null);
    }
  }

  async function handleReject(fpr: string, requestedAt: number) {
    setPendingBusyFpr(fpr);
    setPendingError("");
    try {
      await rejectRoomJoin(endpoint.id, fpr, undefined, requestedAt);
      setLocalPending((prev) => prev.filter((p) => p.fingerprint !== fpr));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPendingError(msg);
      toast(msg, "error");
      if (/pending_conflict|刷新|版本/i.test(msg)) {
        void fetchPendingJoins(endpoint.id).then(setLocalPending).catch(() => {});
      }
    } finally {
      setPendingBusyFpr(null);
    }
  }

  async function handleToggleRole(fpr: string, nextRole: "admin" | "member") {
    setRoleBusyFpr(fpr);
    try {
      await setRoomMemberRoleAction(endpoint.id, fpr, nextRole);
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setRoleBusyFpr(null);
    }
  }

  const hasRoomSubModal = Boolean(confirm || kickTarget || editConfirmOpen);
  const onSubModalOpenChangeRef = useRef(onSubModalOpenChange);
  onSubModalOpenChangeRef.current = onSubModalOpenChange;
  useEffect(() => {
    onSubModalOpenChangeRef.current?.(hasRoomSubModal);
  }, [hasRoomSubModal]);
  useEffect(() => () => onSubModalOpenChangeRef.current?.(false), []);

  async function remove() {
    setBusy(true);
    try {
      await removeRoomEndpoint(endpoint.id, {
        leaveServer: confirm === "leave",
        deleteHistory: isGroup && deleteHistory,
      });
      onRemoved?.();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="room-info" aria-label="独立房间节点">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-[15px] font-semibold">{transportLabel(transport)}</h3>
        <span className="flex items-center gap-1.5 text-xs" role="status">
          <span className="dot" data-status={status} />{roomStatusLabel[status]}
        </span>
      </div>
      <p className="my-2 text-[13px] text-body">{endpoint.name} · {transport === "ws" ? "WS 实时" : "HTTP 同步"}</p>
      <div className="flex items-center gap-1">
        <code className="min-w-0 flex-1 break-all text-xs leading-5">{endpoint.url}</code>
        <CopyButton text={endpoint.url} iconOnly title="复制节点地址" />
      </div>
      {runtime?.lastError && <p role="alert" className="error mt-2">{runtime.lastError}</p>}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <InviteButton endpoint={endpoint} secondary={editing || !primaryInvite} />
        <button
          type="button"
          className="button secondary"
          disabled={busy}
          onClick={() => (editing ? editCloseRef.current?.() : setEditing(true))}
        >
          <Icon name="edit" size={15} />编辑节点
        </button>
        <button type="button" className="button secondary" disabled={busy} onClick={() => reconnectRoomEndpoint(endpoint.id)}>
          <Icon name="refresh" size={15} />重连
        </button>
      </div>
      {editing && (
        <EditEndpointPanel
          endpoint={endpoint}
          onDone={() => setEditing(false)}
          onSubModalOpenChange={setEditConfirmOpen}
          requestCloseRef={editCloseRef}
        />
      )}
      {endpoint.secret && <p className="hint mt-2">邀请链接包含房间口令，请只发给受邀成员。</p>}

      {isAdmin && (
        <section className="mt-4 border-t border-line pt-4" aria-label="待审批入群申请">
          <div className="mb-2 flex items-center justify-between gap-2">
            <h4 className="text-[13px] font-semibold text-ink">
              待审批入群申请（{pendingCount}）
            </h4>
            <button
              type="button"
              className="quiet-action text-xs"
              disabled={pendingLoading || status !== "online"}
              onClick={() => void refreshPending()}
            >
              <Icon name="refresh" size={13} />{pendingLoading ? "刷新中…" : "刷新"}
            </button>
          </div>
          {pendingError && <p className="error mb-2" role="alert">{pendingError}</p>}
          {pendingList.length === 0 ? (
            <p className="rounded-lg bg-linen px-3 py-3 text-center text-xs text-muted">
              {pendingLoading ? "正在读取待审批申请…" : "暂无待审批的入群申请"}
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {pendingList.map((item) => {
                const actionBusy = pendingBusyFpr === item.fingerprint;
                return (
                  <li className="pending-card" key={item.fingerprint}>
                    <div className="flex items-start gap-2.5">
                      <Avatar name={item.displayName} size={32} />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <strong className="truncate text-[13px] text-ink">{item.displayName}</strong>
                          <span className="text-[11px] text-muted">{formatTime(item.requestedAt)}</span>
                        </div>
                        <div className="mt-0.5 flex items-center gap-1">
                          <span
                            className="min-w-0 flex-1 break-all font-mono text-[11px] text-muted"
                            title={fingerprintGroups(item.fingerprint)}
                          >
                            {fingerprintGroups(item.fingerprint)}
                          </span>
                          <CopyButton iconOnly title="复制申请人指纹" text={item.fingerprint} />
                        </div>
                        {item.pqAnchor && (
                          <p className="mt-0.5 font-mono text-[11px] text-safe">
                            PQ 锚点：{item.pqAnchor}
                          </p>
                        )}
                        {item.note && (
                          <p className="mt-1.5 rounded bg-linen px-2 py-1 text-xs leading-5 text-body break-words">
                            附言：{item.note}
                          </p>
                        )}
                      </div>
                    </div>
                    <div className="mt-2.5 flex flex-wrap justify-end gap-2">
                      <button
                        type="button"
                        className="button secondary text-xs"
                        disabled={actionBusy}
                        onClick={() => void handleReject(item.fingerprint, item.requestedAt)}
                      >
                        拒绝
                      </button>
                      <button
                        type="button"
                        className="button secondary text-xs"
                        disabled={actionBusy}
                        onClick={() => void handleApprove(item.fingerprint, item.requestedAt)}
                      >
                        {actionBusy ? "处理中…" : "同意"}
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      )}

      {members.length > 0 && (
        <>
          <h4 className="mb-1 mt-4 text-[13px] font-medium">房间成员（{members.length}/{runtime.maxMembers}）</h4>
          <ul className="max-h-72 overflow-y-auto">
            {members.map(({ fingerprint, online, role }) => {
              const mine = fingerprint === myFpr;
              const name = mine ? `${identity?.name ?? "我"}（我）` : contacts.find((c) => c.fingerprint === fingerprint)?.name ?? "成员";
              const targetRole = role ?? "member";
              const canManageRole = isGroup && myRole === "owner" && !mine && targetRole !== "owner";
              const canKick =
                isGroup &&
                !mine &&
                ((myRole === "owner" && targetRole !== "owner") ||
                  (myRole === "admin" && targetRole === "member"));
              return (
                <li className="member-row flex-wrap" key={fingerprint}>
                  <Avatar name={name} size={32} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-sm">{name}</span>
                      {isGroup && targetRole === "owner" && <span className="role-badge role-owner">群主</span>}
                      {isGroup && targetRole === "admin" && <span className="role-badge role-admin">管理员</span>}
                    </div>
                    <div className="truncate font-mono text-xs text-muted" title={fingerprintGroups(fingerprint)}>
                      {fingerprintGroups(fingerprint)}
                    </div>
                  </div>
                  <span className="text-xs text-muted">{status === "online" && online ? "在线" : "离线"}</span>
                  <CopyButton iconOnly title="复制成员指纹" text={fingerprint} />
                  {(canManageRole || canKick) && (
                    <div className="flex w-full flex-wrap justify-end gap-1.5 pl-10">
                      {canManageRole && (
                        <button
                          type="button"
                          className="quiet-action text-xs"
                          disabled={roleBusyFpr === fingerprint}
                          onClick={() => void handleToggleRole(fingerprint, targetRole === "admin" ? "member" : "admin")}
                        >
                          {targetRole === "admin" ? "取消管理员" : "设为管理员"}
                        </button>
                      )}
                      {canKick && (
                        <button
                          type="button"
                          className="quiet-action text-xs text-danger"
                          onClick={() => setKickTarget({ fpr: fingerprint, name })}
                        >
                          移出群聊
                        </button>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}

      <div className="mt-2 flex flex-wrap justify-between gap-2">
        <button
          type="button"
          className="quiet-action"
          onClick={() => {
            setDeleteHistory(false);
            setConfirm("remove");
          }}
        >
          仅移除本机
        </button>
        <button
          type="button"
          className="quiet-action text-danger"
          onClick={() => {
            setDeleteHistory(false);
            setConfirm("leave");
          }}
        >
          退出服务端房间
        </button>
      </div>

      {confirm && (
        <ConfirmDialog
          title={confirm === "leave" ? "退出服务端房间？" : "仅移除本机节点？"}
          description={
            confirm === "leave"
              ? "将向房间节点请求退出并等待服务端确认（离线时无法确认退出），默认保留本地聊天记录。"
              : "仅从本机移除该节点，保留服务端成员身份和本地聊天记录。"
          }
          action={confirm === "leave" ? "确认退出服务端" : "确认仅移除本机"}
          checkboxLabel={isGroup ? "同时删除本机群组和全部本地聊天记录" : undefined}
          checkboxChecked={deleteHistory}
          onCheckboxChange={isGroup ? setDeleteHistory : undefined}
          onConfirm={remove}
          onClose={() => {
            setConfirm(null);
            setDeleteHistory(false);
          }}
        />
      )}

      {kickTarget && (
        <ConfirmDialog
          title="移出群聊？"
          description={`将「${kickTarget.name}」移出群聊后，对方会被立即断开连接且会话失效，但本机历史消息将保留。`}
          action="确认移出"
          onConfirm={async () => {
            await kickRoomMemberAction(endpoint.id, kickTarget.fpr);
          }}
          onClose={() => setKickTarget(null)}
        />
      )}
    </section>
  );
}

export default function RoomWaitingView({ endpoint }: { endpoint: RoomEndpoint }) {
  const {
    roomRuntimes,
    unlocked,
    checkRoomApprovalStatus,
    cancelPendingRoomJoin,
    removeRoomEndpoint,
  } = useStore();
  const [checking, setChecking] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [reapplyOpen, setReapplyOpen] = useState(false);
  const [editingPending, setEditingPending] = useState(false);
  const pendingEditCloseRef = useRef<(() => void) | null>(null);
  const [confirmRemoveLocal, setConfirmRemoveLocal] = useState(false);
  const [statusError, setStatusError] = useState("");

  const isGroupApproval =
    endpoint.mode === "group" &&
    (endpoint.approvalStatus === "pending" ||
      endpoint.approvalStatus === "rejected" ||
      endpoint.approvalStatus === "expired");
  const isRejected = endpoint.approvalStatus === "rejected";
  const isExpired = endpoint.approvalStatus === "expired";
  const isTerminalApproval = isRejected || isExpired;

  useEffect(() => {
    if (!isGroupApproval || isTerminalApproval || !unlocked || !endpoint.pendingToken) return;
    let disposed = false;
    let inFlight = false;
    const poll = () => {
      if (disposed || inFlight) return;
      inFlight = true;
      void checkRoomApprovalStatus(endpoint.id)
        .then((st) => {
          if (st !== "pending") disposed = true;
        })
        .catch((err) => {
          if (!disposed) setStatusError(err instanceof Error ? err.message : String(err));
        })
        .finally(() => {
          inFlight = false;
        });
    };
    const timer = window.setInterval(poll, 5000);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, [
    checkRoomApprovalStatus,
    endpoint.id,
    endpoint.pendingToken,
    endpoint.revision,
    endpoint.url,
    isGroupApproval,
    isTerminalApproval,
    unlocked,
  ]);

  async function manualRefresh() {
    if (checking) return;
    setChecking(true);
    setStatusError("");
    try {
      await checkRoomApprovalStatus(endpoint.id);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    } finally {
      setChecking(false);
    }
  }

  async function handleCancel() {
    if (cancelling) return;
    setCancelling(true);
    setStatusError("");
    try {
      await cancelPendingRoomJoin(endpoint.id);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    } finally {
      setCancelling(false);
    }
  }

  if (isGroupApproval) {
    return (
      <div className="flex h-full flex-col">
        <header className="page-heading">
          <BackButton />
          <h1 className="truncate">{endpoint.name}</h1>
        </header>
        <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-5">
          <div className="waiting-content">
            <PigeonIcon />
            <h2 className="text-center text-xl font-semibold" aria-live="polite">
              {isRejected
                ? "管理员已拒绝你的入群申请"
                : isExpired
                  ? "入群申请已过期或已失效"
                  : "已提交入群申请，等待群管理员同意"}
            </h2>
            <p className="prose-copy mt-2 text-center">
              {isRejected
                ? "你可以修改验证附言后重新申请，或从本机移除这条记录。"
                : isExpired
                  ? "请重新提交入群申请，或从本机移除这条记录。"
                  : "管理员同意后，密鸽会自动验证并进入群聊，无需重复输入口令。"}
            </p>
            <section className="room-info" aria-label="入群审批状态">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <strong className="text-[14px] text-ink">{endpoint.name}</strong>
                <span className={isTerminalApproval ? "role-badge role-rejected" : "role-badge role-owner"}>
                  {isRejected ? "已被拒绝" : isExpired ? "已过期" : "等待审批"}
                </span>
              </div>
              <p className="mt-2 break-all font-mono text-xs text-muted">{endpoint.url}</p>
              {endpoint.pendingNote && (
                <p className="mt-3 rounded-lg bg-linen px-3 py-2 text-[13px] leading-5 text-body break-words">
                  我的验证附言：{endpoint.pendingNote}
                </p>
              )}
              {isRejected && endpoint.approvalReason && (
                <p className="notice danger mt-3 break-words">
                  拒绝理由：{endpoint.approvalReason}
                </p>
              )}
              {isExpired && (
                <p className="notice danger mt-3 break-words">
                  {endpoint.approvalReason || "入群申请已过期或已失效，请重新申请"}
                </p>
              )}
              {statusError && <p className="error mt-2" role="alert">{statusError}</p>}
              <div className="mt-4 flex flex-wrap justify-end gap-2">
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => (editingPending ? pendingEditCloseRef.current?.() : setEditingPending(true))}
                >
                  <Icon name="edit" size={15} />编辑节点
                </button>
                {isTerminalApproval ? (
                  <>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => setConfirmRemoveLocal(true)}
                    >
                      移除记录
                    </button>
                    <button
                      type="button"
                      className={editingPending ? "button secondary" : "button primary"}
                      onClick={() => setReapplyOpen(true)}
                    >
                      <Icon name="refresh" size={15} />重新申请
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() => setConfirmRemoveLocal(true)}
                    >
                      仅移除本地记录
                    </button>
                    <button
                      type="button"
                      className="button secondary"
                      disabled={cancelling}
                      onClick={() => void handleCancel()}
                    >
                      {cancelling ? "撤回中…" : statusError ? "重试撤回申请" : "撤回申请"}
                    </button>
                    <button
                      type="button"
                      className={editingPending ? "button secondary" : "button primary"}
                      disabled={checking}
                      onClick={() => void manualRefresh()}
                    >
                      <Icon name="refresh" size={15} />{checking ? "查询中…" : "刷新审批状态"}
                    </button>
                  </>
                )}
              </div>
              {editingPending && (
                <EditEndpointPanel
                  endpoint={endpoint}
                  onDone={() => setEditingPending(false)}
                  requestCloseRef={pendingEditCloseRef}
                />
              )}
            </section>
          </div>
        </div>
        {confirmRemoveLocal && (
          <ConfirmDialog
            title={isTerminalApproval ? "移除本地申请记录？" : "仅移除本地记录？"}
            description={
              isTerminalApproval
                ? `将从本机删除「${endpoint.name}」的节点配置与审批结果记录。`
                : `仅从本机移除「${endpoint.name}」的待审批记录，不会向服务端撤回申请；若服务端后续通过审批，需重新加入该节点。`
            }
            action={isTerminalApproval ? "确认移除" : "确认仅移除本地"}
            onConfirm={async () => {
              await removeRoomEndpoint(endpoint.id, { leaveServer: false });
            }}
            onClose={() => setConfirmRemoveLocal(false)}
          />
        )}
        {reapplyOpen && (
          <JoinRoomModal
            initial={{
              url: endpoint.url,
              secret: endpoint.secret,
              name: endpoint.name,
              note: endpoint.pendingNote ?? undefined,
            }}
            onClose={() => setReapplyOpen(false)}
          />
        )}
      </div>
    );
  }

  const runtime = roomRuntimes[endpoint.id];
  const status = runtime?.status ?? "disconnected";
  const isGroup = endpoint.mode === "group";
  const hasPeer = (runtime?.members.length ?? 0) > 1;
  return (
    <div className="flex h-full flex-col">
      <header className="page-heading">
        <BackButton />
        <h1 className="truncate">{endpoint.name}</h1>
      </header>
      <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-5">
        <div className="waiting-content">
          <PigeonIcon />
          <h2 className="text-center text-xl font-semibold" aria-live="polite">
            {status === "online"
              ? isGroup
                ? "正在同步群聊成员"
                : hasPeer
                  ? "正在同步成员公钥"
                  : "等待另一位成员加入"
              : (isGroup ? "群聊房间" : "私聊房间") + roomStatusLabel[status]}
          </h2>
          <p className="prose-copy mt-2 text-center">
            {status === "online"
              ? isGroup
                ? "已连接群聊节点，同步完成后将自动打开群聊会话。"
                : "两人加入后，房间会自动锁定并打开私聊。"
              : status === "connecting"
                ? isGroup
                  ? "正在与群聊节点核验身份，请稍候。"
                  : "正在与节点核验身份，请稍候。"
                : "请检查地址、口令和网络后重试。"}
          </p>
          <RoomInfo endpoint={endpoint} />
        </div>
      </div>
    </div>
  );
}
