import React, { useRef, useState } from "react";
import { useStore, type View } from "../lib/store";
import { Avatar, Icon, PigeonIcon, roomStatusLabel } from "./common";
import { shortTime, type RoomEndpoint } from "../lib/types";
import { isImageMime, parseAttachmentMessage } from "../lib/fileTransfer";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";

function formatPreviewBody(body: string): string {
  const att = parseAttachmentMessage(body);
  if (!att) return body;
  const tag = isImageMime(att.mime, att.name) ? "[图片]" : "[文件]";
  return att.caption ? `${tag} ${att.name} · ${att.caption}` : `${tag} ${att.name}`;
}

interface SidebarProps {
  onAddContact: () => void;
  onCreateRoom: () => void;
  onServerSettings: () => void;
  onJoin: () => void;
}

interface Conversation {
  title: string;
  target: Extract<View, { type: "chat" | "group" | "room" }>;
  active: boolean;
  createdAt: number;
  preview: string;
  endpoint?: RoomEndpoint;
  verified?: boolean;
  online?: boolean;
  relay?: boolean;
}

export default function Sidebar({ onAddContact, onCreateRoom, onServerSettings, onJoin }: SidebarProps) {
  const {
    updates, unlocked, demoMode, identity, contacts, groups, messages, view, setView, lock, partials, relayStatus, relayServerName,
    roomEndpoints, roomRuntimes, endpointForContact, endpointsForContact, endpointForGroup, onlineFprs,
  } = useStore();
  const [query, setQuery] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  useBackHandler(query.length > 0, () => setQuery(""), { priority: BACK_PRIORITY.SEARCH });
  const search = query.trim().toLowerCase();
  const unknownCount = (messages.unknown ?? []).length;
  const showUnknown = unknownCount > 0 && "未识别的密文".includes(search);

  const conversations: Conversation[] = [];
  for (const endpoint of roomEndpoints) {
    const isPendingGroup =
      endpoint.mode === "group" &&
      (endpoint.approvalStatus === "pending" ||
        endpoint.approvalStatus === "rejected" ||
        endpoint.approvalStatus === "expired");
    const isWaitingDm =
      endpoint.mode === "dm" && !contacts.some((contact) => contact.id === endpoint.contactId);
    if (!isWaitingDm && !isPendingGroup) continue;
    const status = roomRuntimes[endpoint.id]?.status ?? "disconnected";
    conversations.push({
      title: endpoint.name,
      target: { type: "room", endpointId: endpoint.id },
      active: view?.type === "room" && view.endpointId === endpoint.id,
      createdAt: endpoint.createdAt,
      preview: isPendingGroup
        ? endpoint.approvalStatus === "rejected"
          ? "入群申请已被拒绝"
          : endpoint.approvalStatus === "expired"
            ? "入群申请已过期，请重新申请"
            : "等待管理员审批入群"
        : roomRuntimes[endpoint.id]?.lastError ?? (status === "online" ? "等待另一位成员加入" : "双人私聊"),
      endpoint,
    });
  }
  for (const group of groups) {
    const history = messages[group.id] ?? [];
    const last = history[history.length - 1];
    const sender = last?.direction === "out" ? "你" : contacts.find((c) => c.fingerprint === last?.senderFpr)?.name;
    conversations.push({
      title: group.name,
      target: { type: "group", groupId: group.id },
      active: view?.type === "group" && view.groupId === group.id,
      createdAt: last?.createdAt ?? group.createdAt,
      preview: last ? (sender ? sender + "：" : "") + formatPreviewBody(last.body) : `${group.members.length} 位成员`,
      endpoint: endpointForGroup(group.id),
      relay: !group.id.startsWith("sr_"),
    });
  }
  for (const contact of contacts) {
    const history = messages[String(contact.id)] ?? [];
    const last = history[history.length - 1];
    const allDmEndpoints = endpointsForContact(contact.id);
    const activeEndpointId = view?.type === "chat" && view.contactId === contact.id ? view.endpointId : undefined;
    const matching = search && !contact.name.toLowerCase().includes(search)
      ? allDmEndpoints.find((room) => [room.name, room.url].some((v) => v.toLowerCase().includes(search)))
      : undefined;
    const endpoint = matching ?? endpointForContact(contact.id, activeEndpointId);
    const runtime = endpoint && roomRuntimes[endpoint.id];
    const presence = runtime?.status === "online" ? runtime.onlineFprs : onlineFprs;
    conversations.push({
      title: contact.name,
      target: { type: "chat", contactId: contact.id, endpointId: endpoint?.id },
      active: view?.type === "chat" && view.contactId === contact.id,
      createdAt: last?.createdAt ?? contact.createdAt,
      preview: last
        ? (last.direction === "out" ? "你：" : "") + formatPreviewBody(last.body)
        : allDmEndpoints.length > 1
          ? `已绑定 ${allDmEndpoints.length} 条私聊线路`
          : "还没有消息",
      verified: contact.verified,
      online: !!contact.fingerprint && presence.includes(contact.fingerprint),
      endpoint,
      relay: relayStatus === "online" && !!contact.fingerprint,
    });
  }
  const visible = conversations
    .filter(({ title, endpoint }) => [title, endpoint?.name, endpoint?.url].some((value) => value?.toLowerCase().includes(search)))
    .sort((a, b) => b.createdAt - a.createdAt);

  return (
    <aside className="sidebar" aria-label="会话列表">
      <header className="identity-row">
        <Avatar name={identity?.name ?? ""} size={42} />
        <div className="min-w-0 flex-1">
          <h1 className="truncate font-semibold">{identity?.name}</h1>
          <div className="mt-0.5 flex flex-wrap items-center gap-1 text-xs text-muted">
            <span className="flex items-center gap-1 whitespace-nowrap"><Icon name="unlock" size={12} />已解锁</span>
            {demoMode && <span className="ml-1 whitespace-nowrap text-clay">演示模式（离线隔离）</span>}
          </div>
        </div>
        <button className="icon-button" title="锁定私钥" aria-label="锁定私钥" onClick={lock}>
          <Icon name="lock" />
        </button>
        <button className="icon-button relative" title="设置" aria-label="设置" aria-pressed={view?.type === "settings"} onClick={() => setView(view?.type === "settings" ? null : { type: "settings" })}>
          <Icon name="settings" size={20} />
          {unlocked && updates?.badge && <span className="update-dot" role="img" aria-label="有新版本" />}
        </button>
      </header>

      <div className="search-field">
        <Icon name="search" size={16} />
        <input ref={searchRef} type="search" aria-label="搜索会话或房间" placeholder="搜索会话或房间"
          value={query} onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) return;
            if (e.key === "Escape") setQuery("");
            if (e.key === "Enter" && search) {
              if (visible.length) setView(visible[0].target);
              else if (showUnknown) setView({ type: "unknown" });
            }
          }}
        />
        {query && (
          <button className="icon-button" aria-label="清空搜索" onClick={() => { setQuery(""); searchRef.current?.focus(); }}>
            <Icon name="x" size={16} />
          </button>
        )}
      </div>
      <h2 className="px-5 pb-1 pt-3 text-sm font-semibold">会话</h2>
      <nav className="conversation-list">
        {visible.length === 0 && !showUnknown && (
          <div className="sidebar-empty" role="status">
            {search ? "没有找到匹配的会话" : (
              <>
                <PigeonIcon />
                <p>还没有会话</p>
                <p>在下方部署或连接「私人中继」（推荐 Workers）即可无限私聊建群，也支持独立单房间或离线密文。</p>
              </>
            )}
          </div>
        )}
        {visible.map(({ target, title, active, endpoint, preview, createdAt, verified, online, relay }) => {
          const runtime = endpoint && roomRuntimes[endpoint.id];
          const transport = runtime?.transport ?? endpoint?.transport;
          const status = endpoint ? runtime?.status ?? "disconnected" : relay ? relayStatus : "disconnected";
          const label = transport === "ws" ? "CF 实时" : transport === "http" ? "Vercel 同步" : relay ? "私人中继" : "离线密文";
          const group = target.type === "group";
          const myRole =
            group && runtime
              ? runtime.myRole ?? runtime.members.find((m) => m.fingerprint === identity?.fingerprint)?.role
              : undefined;
          const pendingCount =
            group && (myRole === "owner" || myRole === "admin") ? (runtime?.pendingJoinCount ?? 0) : 0;
          const key = group ? target.groupId : target.type === "chat" ? target.contactId : target.endpointId;
          return (
            <button
              key={target.type + key}
              className="conversation"
              aria-current={active ? "page" : undefined}
              onClick={() => setView(target)}
            >
              <span className="relative">
                {target.type === "room" ? <span className="waiting-avatar"><Icon name="mail" size={20} /></span> : <Avatar name={title} group={group} size={42} />}
                {online && <span className="presence" title="对方在线" />}
              </span>
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-1.5">
                  <span className="truncate text-[15px] font-medium">{title}</span>
                  {verified && <span className="text-safe" title="已验证身份"><Icon name="verified" size={15} /></span>}
                  <time className="ml-auto shrink-0 text-xs text-muted">{shortTime(createdAt)}</time>
                </span>
                <span className="my-0.5 block truncate text-[13px] text-body">{preview}</span>
                <span className="channel" data-transport={transport} title={endpoint?.name}>
                  <span className="dot" data-status={status} />{label}
                  {endpoint && status !== "online" && <span> · {roomStatusLabel[status]}</span>}
                  {pendingCount > 0 && <span className="pending-badge">{pendingCount} 条待审批</span>}
                </span>
              </span>
            </button>
          );
        })}
        {showUnknown && (
          <button className="conversation" aria-current={view?.type === "unknown" ? "page" : undefined} onClick={() => setView({ type: "unknown" })}>
            <Icon name="inbox" className="text-clay" size={20} />
            <span>未识别的密文（{unknownCount}）</span>
          </button>
        )}
      </nav>

      <footer className="sidebar-footer">
        {partials.length > 0 && <p className="pb-2 text-center text-xs text-clay">{partials.length} 条消息在等待剩余密文块</p>}
        <div className="sidebar-actions">
          <button onClick={onJoin}><Icon name="link" size={19} />加入房间</button>
          <button onClick={onCreateRoom} title="在私人中继无限建群，或部署进阶独立单房间" aria-haspopup="dialog">
            <Icon name="edit" size={19} />新建房间
          </button>
          <button onClick={onAddContact}><Icon name="userPlus" size={19} />添加联系人</button>
        </div>
        <button className="relay-action" onClick={onServerSettings} title="私人中继设置（推荐 Cloudflare Workers）">
          <Icon name="globe" size={16} />私人中继
          <span className="dot ml-auto" data-status={relayStatus} />
          <span className="min-w-0 truncate">{relayStatus === "online" && relayServerName ? relayServerName : roomStatusLabel[relayStatus]}</span>
          <Icon name="chevronDown" className="-rotate-90" size={14} />
        </button>
      </footer>
    </aside>
  );
}
