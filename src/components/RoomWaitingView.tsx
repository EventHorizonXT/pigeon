import React, { useState } from "react";
import { useStore } from "../lib/store";
import { buildRoomInvite } from "../lib/roomInvite";
import { fingerprintGroups, type RoomEndpoint } from "../lib/types";
import { Avatar, BackButton, CopyButton, Icon, PigeonIcon, roomStatusLabel, transportLabel } from "./common";
import JoinRoomModal from "./JoinRoomModal";

export function InviteButton({ endpoint, compact = false }: { endpoint: RoomEndpoint; compact?: boolean }) {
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
      className={compact ? "invite-compact" : "button primary"}
    />
  );
}

export function RoomInfo({ endpoint, onRemoved }: { endpoint: RoomEndpoint; onRemoved?: () => void }) {
  const { roomRuntimes, reconnectRoomEndpoint, removeRoomEndpoint, identity, contacts } = useStore();
  const [confirm, setConfirm] = useState<"leave" | "remove" | null>(null);
  const [deleteHistory, setDeleteHistory] = useState(false);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const runtime = roomRuntimes[endpoint.id];
  const transport = runtime?.transport ?? endpoint.transport;
  const status = runtime?.status ?? "disconnected";
  const members = runtime?.members ?? [];
  const isGroup = endpoint.mode === "group";

  async function remove() {
    setBusy(true);
    setError("");
    try {
      await removeRoomEndpoint(endpoint.id, {
        leaveServer: confirm === "leave",
        deleteHistory: isGroup && deleteHistory,
      });
      onRemoved?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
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
        <InviteButton endpoint={endpoint} />
        <button className="button secondary" disabled={busy} onClick={() => reconnectRoomEndpoint(endpoint.id)}>
          <Icon name="refresh" size={15} />重连
        </button>
        {status === "error" && <button className="quiet-action" onClick={() => setEditing(true)}>重新验证</button>}
      </div>
      {endpoint.secret && <p className="hint mt-2">邀请链接包含房间口令，请只发给受邀成员。</p>}
      {members.length > 0 && (
        <>
          <h4 className="mb-1 mt-4 text-[13px] font-medium">房间成员（{members.length}/{runtime.maxMembers}）</h4>
          <ul className="max-h-52 overflow-y-auto">
            {members.map(({ fingerprint, online }) => {
              const mine = fingerprint === identity?.fingerprint;
              const name = mine ? identity.name + "（我）" : contacts.find((c) => c.fingerprint === fingerprint)?.name ?? "成员";
              return (
                <li className="member-row" key={fingerprint}>
                  <Avatar name={name} size={32} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm">{name}</div>
                    <div className="truncate font-mono text-xs text-muted" title={fingerprintGroups(fingerprint)}>{fingerprintGroups(fingerprint)}</div>
                  </div>
                  <span className="text-xs text-muted">{status === "online" && online ? "在线" : "离线"}</span>
                  <CopyButton iconOnly title="复制成员指纹" text={fingerprint} />
                </li>
              );
            })}
          </ul>
        </>
      )}
      {confirm ? (
        <div className="notice mt-3">
          <p>{confirm === "leave"
            ? "将向房间节点请求退出并等待服务端确认（离线时无法确认退出），默认保留本地聊天记录。"
            : "仅从本机移除该节点，保留服务端成员身份和本地聊天记录。"}</p>
          {isGroup && (
            <label className="mt-2 flex cursor-pointer items-center gap-2 text-xs text-body">
              <input
                type="checkbox"
                checked={deleteHistory}
                onChange={(e) => setDeleteHistory(e.target.checked)}
              />
              同时删除本机群组和全部本地聊天记录
            </label>
          )}
          <div className="button-row mt-3">
            <button className="button secondary" disabled={busy} onClick={() => { setConfirm(null); setDeleteHistory(false); setError(""); }}>取消</button>
            <button className="button destructive" disabled={busy} onClick={remove}>
              {busy ? "处理中…" : confirm === "leave" ? "确认退出服务端" : "确认仅移除本机"}
            </button>
          </div>
          {error && <p className="error" role="alert">{error}</p>}
        </div>
      ) : (
        <div className="mt-2 flex flex-wrap justify-between gap-2">
          <button className="quiet-action" onClick={() => setConfirm("remove")}>仅移除本机</button>
          <button className="quiet-action text-danger" onClick={() => setConfirm("leave")}>退出服务端房间</button>
        </div>
      )}
      {editing && <JoinRoomModal initial={{ ...endpoint, peer: endpoint.expectedPeerFpr ?? undefined }} onClose={() => setEditing(false)} />}
    </section>
  );
}

export default function RoomWaitingView({ endpoint }: { endpoint: RoomEndpoint }) {
  const { roomRuntimes } = useStore();
  const runtime = roomRuntimes[endpoint.id];
  const status = runtime?.status ?? "disconnected";
  const hasPeer = runtime?.members.length > 1;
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
            {status === "online" ? hasPeer ? "正在同步成员公钥" : "等待另一位成员加入" : "私聊房间" + roomStatusLabel[status]}
          </h2>
          <p className="prose-copy mt-2 text-center">
            {status === "online"
              ? "两人加入后，房间会自动锁定并打开私聊。"
              : status === "connecting" ? "正在与节点核验身份，请稍候。" : "请检查地址、口令和网络后重试。"}
          </p>
          <RoomInfo endpoint={endpoint} />
        </div>
      </div>
    </div>
  );
}
