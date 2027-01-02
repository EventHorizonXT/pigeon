import React, { useEffect, useRef, useState } from "react";
import { useStore, type View } from "../lib/store";
import { Avatar, ConfirmDialog, ContextMenu, Icon, PigeonIcon, roomStatusLabel, type ContextMenuItem } from "./common";
import { deriveRelayDisplayState, FirstEntryPaths } from "./ConnectionGuide";
import { emptyPreferences, sortConversations } from "../lib/conversationPreferences";
import { shortTime, type RoomEndpoint } from "../lib/types";
import { latestChronologicalMessage } from "../lib/messageOrdering";
import { isImageMime, parseAttachmentMessage } from "../lib/fileTransfer";
import { isUndecryptedMessage } from "../lib/messageActions";
import { buildRoomInvite } from "../lib/roomInvite";
import { copyText } from "../lib/platform";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";

const SIDEBAR_WIDTH_KEY = "pigeon.sidebarWidth";
const DEFAULT_SIDEBAR_WIDTH = 304;
const MIN_SIDEBAR_WIDTH = 260;
const MAX_SIDEBAR_WIDTH = 380;

function loadSidebarWidth(): number {
  try {
    const raw = Number(localStorage.getItem(SIDEBAR_WIDTH_KEY));
    if (Number.isFinite(raw) && raw >= MIN_SIDEBAR_WIDTH && raw <= MAX_SIDEBAR_WIDTH) return raw;
  } catch {
    // 忽略无 localStorage 环境
  }
  return DEFAULT_SIDEBAR_WIDTH;
}

function formatPreviewMessage(msg: Pick<import("../lib/types").Message, "id" | "body" | "actions">): string {
  if (msg.actions?.recalled) return "已撤回";
  if (isUndecryptedMessage(msg)) return "加密消息（暂无法解密）";
  const att = parseAttachmentMessage(msg.body);
  if (!att) return msg.body;
  const tag = isImageMime(att.mime, att.name) ? "[图片]" : "[文件]";
  return att.caption ? `${tag} ${att.name} · ${att.caption}` : `${tag} ${att.name}`;
}

interface SidebarProps {
  onAddContact: () => void;
  onCreateRoom: () => void;
  onServerSettings: () => void;
  onDeployRelay?: () => void;
  onOfflineExchange?: () => void;
  onJoin: () => void;
  searchInputRef?: React.RefObject<HTMLInputElement>;
  collapsed?: boolean;
  onToggleCollapse?: () => void;
  unreadCounts?: Record<string, number>;
  onMarkRead?: (convKey: string) => void;
}

interface Conversation {
  convKey: string;
  title: string;
  target: Extract<View, { type: "chat" | "group" | "room" }>;
  active: boolean;
  createdAt: number;
  preview: string;
  endpoint?: RoomEndpoint;
  verified?: boolean;
  online?: boolean;
  relay?: boolean;
  unread: number;
}

export default function Sidebar({
  onAddContact,
  onCreateRoom,
  onServerSettings,
  onDeployRelay,
  onOfflineExchange,
  onJoin,
  searchInputRef,
  collapsed = false,
  onToggleCollapse,
  unreadCounts = {},
  onMarkRead,
}: SidebarProps) {
  const {
    updates, unlocked, demoMode, identity, contacts, groups, messages, view, setView, lock, partials, relayStatus, relayError = null, relayServerName,
    roomEndpoints, roomRuntimes, endpointForContact, endpointsForContact, endpointForGroup, onlineFprs, reconnectRoomEndpoint, toast,
    deleteContact, leaveGroup, removeRoomEndpoint,
    conversationPreferences: prefs = emptyPreferences(), setConversationPreference,
    hiddenPrefsCorrupted = false,
    sortPrefsCorrupted = false,
    retryLoadConversationPreferences,
    resetCorruptedPreferences,
    profiles = [], activeProfileId = "default", switchProfile, createProfile,
  } = useStore();
  const relayDisplayState = deriveRelayDisplayState(relayStatus, relayError);
  const [query, setQuery] = useState("");
  const [width, setWidth] = useState(loadSidebarWidth);
  const [resizing, setResizing] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; conv: Conversation; anchorEl: HTMLElement | null } | null>(null);
  const [confirmRemoveConv, setConfirmRemoveConv] = useState<Conversation | null>(null);
  const [confirmResetPrefsScope, setConfirmResetPrefsScope] = useState<"hidden" | "sort" | null>(null);
  const [recoveringPrefs, setRecoveringPrefs] = useState(false);
  const [deleteGroupHistory, setDeleteGroupHistory] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);
  const [profileBusy, setProfileBusy] = useState(false);
  const profilePopoverRef = useRef<HTMLDivElement>(null);
  const profileMenuRef = useRef<HTMLDivElement>(null);
  const profileTriggerRef = useRef<HTMLButtonElement>(null);
  const internalSearchRef = useRef<HTMLInputElement>(null);
  const searchRef = searchInputRef ?? internalSearchRef;
  const listRef = useRef<HTMLElement>(null);
  const longPressTimer = useRef<number>();
  useBackHandler(profileMenuOpen, () => setProfileMenuOpen(false), { priority: BACK_PRIORITY.DRAWER });
  useBackHandler(query.length > 0, () => setQuery(""), { priority: BACK_PRIORITY.SEARCH });

  useEffect(() => () => window.clearTimeout(longPressTimer.current), []);

  useEffect(() => {
    if (!profileMenuOpen) return;
    requestAnimationFrame(() => {
      profileMenuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus();
    });
    const onPointerDown = (e: PointerEvent) => {
      if (profilePopoverRef.current && !profilePopoverRef.current.contains(e.target as Node)) {
        setProfileMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setProfileMenuOpen(false);
        profileTriggerRef.current?.focus();
      }
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [profileMenuOpen]);

  function handleProfileMenuKeyDown(event: React.KeyboardEvent<HTMLDivElement>) {
    const items = Array.from(
      profileMenuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? [],
    );
    if (!items.length) return;
    const idx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      items[(idx + 1 + items.length) % items.length]?.focus();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      items[(idx - 1 + items.length) % items.length]?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      items[0]?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      items[items.length - 1]?.focus();
    }
  }

  const canSwitchProfiles = typeof switchProfile === "function" && typeof createProfile === "function";

  async function handleSidebarSwitchProfile(targetId: string) {
    if (!switchProfile || profileBusy) return;
    if (targetId === activeProfileId) {
      setProfileMenuOpen(false);
      return;
    }
    setProfileBusy(true);
    try {
      setProfileMenuOpen(false);
      await switchProfile(targetId);
    } catch (e) {
      toast?.(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setProfileBusy(false);
    }
  }

  async function handleSidebarCreateProfile() {
    if (!createProfile || profileBusy) return;
    setProfileBusy(true);
    try {
      setProfileMenuOpen(false);
      await createProfile();
    } catch (e) {
      toast?.(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setProfileBusy(false);
    }
  }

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
      convKey: `room:${endpoint.id}`,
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
      unread: 0,
    });
  }
  for (const group of groups) {
    const history = messages[group.id] ?? [];
    const last = latestChronologicalMessage(history);
    const sender = last?.direction === "out" ? "你" : contacts.find((c) => c.fingerprint === last?.senderFpr)?.name;
    const convKey = `group:${group.id}`;
    conversations.push({
      convKey,
      title: group.name,
      target: { type: "group", groupId: group.id },
      active: view?.type === "group" && view.groupId === group.id,
      createdAt: last?.createdAt ?? group.createdAt,
      preview: hiddenPrefsCorrupted
        ? "已暂隐（等待恢复本机隐藏列表）"
        : last
          ? (sender ? sender + "：" : "") + formatPreviewMessage(last)
          : `${group.members.length} 位成员`,
      endpoint: endpointForGroup(group.id),
      relay: !group.id.startsWith("sr_"),
      unread: unreadCounts[convKey] ?? 0,
    });
  }
  for (const contact of contacts) {
    const history = messages[String(contact.id)] ?? [];
    const last = latestChronologicalMessage(history);
    const allDmEndpoints = endpointsForContact(contact.id);
    const activeEndpointId = view?.type === "chat" && view.contactId === contact.id ? view.endpointId : undefined;
    const matching = search && !contact.name.toLowerCase().includes(search)
      ? allDmEndpoints.find((room) => [room.name, room.url].some((v) => v.toLowerCase().includes(search)))
      : undefined;
    const endpoint = matching ?? endpointForContact(contact.id, activeEndpointId);
    const runtime = endpoint && roomRuntimes[endpoint.id];
    const presence = runtime?.status === "online" ? runtime.onlineFprs : onlineFprs;
    const convKey = `chat:${contact.id}`;
    conversations.push({
      convKey,
      title: contact.name,
      target: { type: "chat", contactId: contact.id, endpointId: endpoint?.id },
      active: view?.type === "chat" && view.contactId === contact.id,
      createdAt: last?.createdAt ?? contact.createdAt,
      preview: hiddenPrefsCorrupted
        ? "已暂隐（等待恢复本机隐藏列表）"
        : last
          ? (last.direction === "out" ? "你：" : "") + formatPreviewMessage(last)
          : allDmEndpoints.length > 1
            ? `已绑定 ${allDmEndpoints.length} 条私聊线路`
            : "还没有消息",
      verified: contact.verified,
      online: !!contact.fingerprint && presence.includes(contact.fingerprint),
      endpoint,
      relay: relayStatus === "online" && !!contact.fingerprint,
      unread: unreadCounts[convKey] ?? 0,
    });
  }
  const visible = sortConversations(conversations
    .filter(({ title, endpoint }) => [title, endpoint?.name, endpoint?.url].some((value) => value?.toLowerCase().includes(search)))
    , prefs);
  const archivedCount = visible.filter(c => prefs.archived.has(c.convKey)).length;
  const [archivesOpen, setArchivesOpen] = useState(false);
  const showArchives = archivesOpen || !!search;

  const SIDEBAR_NAV_SELECTOR = "button.conversation, button.sidebar-archive-toggle:not(:disabled)";

  function archiveToggle() {
    return (
      <button type="button" className="quiet-action w-full sidebar-archive-toggle" aria-expanded={showArchives}
        disabled={!!search} onClick={() => setArchivesOpen(open => !open)}>
        <Icon name="chevronDown" size={14} className={showArchives ? "" : "-rotate-90"} />
        已归档会话（{archivedCount}）
      </button>
    );
  }

  function startResize(event: React.PointerEvent<HTMLDivElement>) {
    event.preventDefault();
    const startX = event.clientX;
    const startW = width;
    setResizing(true);
    const onMove = (e: PointerEvent) => {
      const next = Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, Math.round(startW + (e.clientX - startX))));
      setWidth(next);
    };
    const onUp = (e: PointerEvent) => {
      const finalW = Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, Math.round(startW + (e.clientX - startX))));
      setResizing(false);
      try {
        localStorage.setItem(SIDEBAR_WIDTH_KEY, String(finalW));
      } catch {
        // 忽略
      }
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  }

  function handleListKeyDown(event: React.KeyboardEvent<HTMLElement>) {
    if (event.key === "Escape" && query) {
      event.preventDefault();
      setQuery("");
      searchRef.current?.focus();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    // M-5: 让归档开关按钮参与上下方向键导航，避免全部归档并折叠时键盘无落点
    const buttons = Array.from(listRef.current?.querySelectorAll<HTMLButtonElement>(SIDEBAR_NAV_SELECTOR) ?? []);
    if (!buttons.length) return;
    const idx = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (idx === -1) return;
    event.preventDefault();
    const nextIdx = event.key === "ArrowDown"
      ? (idx + 1) % buttons.length
      : (idx - 1 + buttons.length) % buttons.length;
    buttons[nextIdx]?.focus();
  }

  function buildContextMenuItems(conv: Conversation): ContextMenuItem[] {
    const items: ContextMenuItem[] = [
      {
        id: "open",
        label: "打开会话",
        icon: "mail",
        onSelect: () => setView(conv.target),
      },
    ];
    if (conv.target.type === "chat" || conv.target.type === "group") {
      items.push({
        id: "inspect",
        label: "查看详情",
        icon: "info",
        onSelect: () => {
          setView(conv.target);
          requestAnimationFrame(() => {
            window.dispatchEvent(new CustomEvent("pigeon:open-inspector"));
          });
        },
      });
    }
    if (setConversationPreference) {
      for (const field of ["pinned", "archived"] as const) {
        const enabled = prefs[field].has(conv.convKey);
        items.push({
          id: field,
          label: field === "pinned" ? (enabled ? "取消置顶" : "置顶会话") : (enabled ? "取消归档" : "归档会话"),
          onSelect: () => {
            const unarchivedKeys = visible
              .filter((c) => !prefs.archived.has(c.convKey))
              .map((c) => c.convKey);
            const oldIndex = unarchivedKeys.indexOf(conv.convKey);
            void setConversationPreference(field, conv.convKey, !enabled)
              .then(() => {
                // M-5: 归档并折叠后原会话按钮消失，显式将焦点交至相邻会话或归档开关
                if (field === "archived" && !enabled && !showArchives) {
                  requestAnimationFrame(() => {
                    const navBtns = Array.from(
                      listRef.current?.querySelectorAll<HTMLButtonElement>(SIDEBAR_NAV_SELECTOR) ?? [],
                    );
                    if (navBtns.length === 0) {
                      searchRef.current?.focus();
                      return;
                    }
                    const targetIdx = oldIndex >= 0 ? Math.min(oldIndex, navBtns.length - 1) : 0;
                    navBtns[targetIdx]?.focus();
                  });
                }
              })
              .catch((err) => {
                const msg = err instanceof Error ? err.message : "";
                toast(msg ? msg.replace(/^Error:\s*/, "") : "会话偏好保存失败，请重试", "error");
              });
          },
        });
      }
    }
    if (conv.unread > 0 && onMarkRead) {
      items.push({
        id: "mark-read",
        label: "标为已读",
        icon: "check",
        onSelect: () => onMarkRead(conv.convKey),
      });
    }
    if (conv.endpoint) {
      const ep = conv.endpoint;
      items.push(
        {
          id: "copy-invite",
          label: "复制邀请链接",
          icon: "link",
          separatorBefore: true,
          onSelect: async () => {
            try {
              const link = buildRoomInvite({
                url: ep.url,
                secret: ep.secret,
                name: ep.name,
                peer: ep.mode === "dm" ? identity?.fingerprint : undefined,
              });
              await copyText(link);
              toast?.("已复制房间邀请链接", "success");
            } catch {
              toast?.("复制失败，请检查剪贴板权限后重试", "error");
            }
          },
        },
        {
          id: "reconnect",
          label: "重连节点",
          icon: "refresh",
          onSelect: () => reconnectRoomEndpoint?.(ep.id),
        },
      );
    }
    if (
      (conv.target.type === "chat" && typeof deleteContact === "function") ||
      (conv.target.type === "group" &&
        typeof leaveGroup === "function" &&
        (Boolean(conv.endpoint) || !conv.target.groupId.startsWith("sr_"))) ||
      (conv.target.type === "room" && conv.endpoint && typeof removeRoomEndpoint === "function")
    ) {
      items.push({
        id: "remove-conv",
        label:
          conv.target.type === "group"
            ? "退出群聊"
            : conv.target.type === "room"
              ? "移除房间"
              : "删除联系人",
        icon: "trash",
        destructive: true,
        separatorBefore: true,
        onSelect: () => {
          setDeleteGroupHistory(false);
          setConfirmRemoveConv(conv);
        },
      });
    }
    return items;
  }

  if (collapsed) return null;

  return (
    <div className="sidebar-shell">
      <aside className="sidebar" aria-label="会话列表" style={{ width }}>
        <header className="identity-row relative" ref={profilePopoverRef}>
          {canSwitchProfiles ? (
            <button
              ref={profileTriggerRef}
              type="button"
              className="identity-switch-trigger"
              data-testid="sidebar-profile-switcher-btn"
              aria-haspopup="menu"
              aria-expanded={profileMenuOpen}
              title="切换或管理本地身份"
              disabled={profileBusy}
              onClick={() => setProfileMenuOpen((v) => !v)}
            >
              <Avatar name={identity?.name ?? ""} size={40} />
              <div className="min-w-0 flex-1 text-left">
                <div className="flex items-center gap-1">
                  <h1 className="truncate text-[0.9375rem] font-semibold">{identity?.name}</h1>
                  <Icon name={profileMenuOpen ? "chevronUp" : "chevronDown"} size={13} className="shrink-0 text-muted" />
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-1 text-xs text-muted">
                  <span className="flex items-center gap-1 whitespace-nowrap"><Icon name="unlock" size={12} />已解锁</span>
                  {demoMode && <span className="ml-1 whitespace-nowrap text-clay">演示模式（离线隔离）</span>}
                </div>
              </div>
            </button>
          ) : (
            <>
              <Avatar name={identity?.name ?? ""} size={40} />
              <div className="min-w-0 flex-1">
                <h1 className="truncate text-[0.9375rem] font-semibold">{identity?.name}</h1>
                <div className="mt-0.5 flex flex-wrap items-center gap-1 text-xs text-muted">
                  <span className="flex items-center gap-1 whitespace-nowrap"><Icon name="unlock" size={12} />已解锁</span>
                  {demoMode && <span className="ml-1 whitespace-nowrap text-clay">演示模式（离线隔离）</span>}
                </div>
              </div>
            </>
          )}
          {profileMenuOpen && canSwitchProfiles && (
            <div
              ref={profileMenuRef}
              className="sidebar-profile-popover"
              role="menu"
              aria-label="切换本地身份"
              data-testid="sidebar-profile-menu"
              onKeyDown={handleProfileMenuKeyDown}
            >
              <div className="sidebar-profile-popover-title">本机身份（单活隔离）</div>
              <div className="profile-switcher-items">
                {profiles.map((p) => {
                  const isActive = p.id === activeProfileId;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      role="menuitem"
                      className="profile-switcher-item"
                      data-active={isActive ? "true" : undefined}
                      data-testid={`sidebar-profile-option-${p.id}`}
                      disabled={profileBusy}
                      onClick={() => void handleSidebarSwitchProfile(p.id)}
                    >
                      <Avatar name={p.label} size={26} />
                      <span className="min-w-0 flex-1 text-left">
                        <span className="block truncate text-[0.8125rem] font-medium text-ink">{p.label}</span>
                        {p.fingerprintPrefix && (
                          <span className="block font-mono text-[0.75rem] text-muted">
                            {p.fingerprintPrefix.slice(0, 8).toUpperCase()}
                          </span>
                        )}
                      </span>
                      {isActive && <Icon name="check" size={14} className="text-clay" />}
                    </button>
                  );
                })}
              </div>
              <div className="profile-switcher-footer">
                <button
                  type="button"
                  role="menuitem"
                  className="profile-switcher-add"
                  data-testid="sidebar-add-profile-btn"
                  disabled={profileBusy}
                  onClick={() => void handleSidebarCreateProfile()}
                >
                  <Icon name="plus" size={14} />
                  <span>添加新身份</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="profile-switcher-manage"
                  data-testid="sidebar-manage-profiles-btn"
                  disabled={profileBusy}
                  onClick={() => {
                    setProfileMenuOpen(false);
                    try {
                      sessionStorage.setItem("pigeon.settings.lastTab", "identity");
                    } catch {
                      // 忽略
                    }
                    if (typeof window !== "undefined") {
                      window.dispatchEvent(new CustomEvent("pigeon:settings-tab", { detail: "identity" }));
                    }
                    setView({ type: "settings" });
                  }}
                >
                  <Icon name="settings" size={14} />
                  <span>管理身份</span>
                </button>
              </div>
            </div>
          )}
          {onToggleCollapse && (
            <button
              type="button"
              className="icon-button sidebar-collapse-btn"
              title="隐藏边栏 (⌃⌘S)"
              aria-label="隐藏边栏"
              onClick={onToggleCollapse}
            >
              <Icon name="sidebar" size={18} />
            </button>
          )}
          <button type="button" className="icon-button" title="锁定私钥 (⇧⌘L)" aria-label="锁定私钥" onClick={lock}>
            <Icon name="lock" size={18} />
          </button>
          <button
            type="button"
            className="icon-button relative"
            title="设置 (⌘,)"
            aria-label="设置"
            aria-pressed={view?.type === "settings"}
            onClick={() => setView(view?.type === "settings" ? null : { type: "settings" })}
          >
            <Icon name="settings" size={19} />
            {unlocked && updates?.badge && <span className="update-dot" role="img" aria-label="有新版本" />}
          </button>
        </header>

        {/* 桌面端位于边栏顶部，移动端通过 CSS order 移至底部拇指区 */}
        <div className="sidebar-actions-bar">
          <div className="sidebar-actions">
            <button type="button" onClick={onJoin}><Icon name="link" size={17} />接受邀请</button>
            <button type="button" onClick={onCreateRoom} title="在私人中继无限建群，或部署进阶独立单房间 (⌘N)" aria-haspopup="dialog">
              <Icon name="edit" size={17} />新建房间
            </button>
            <button type="button" onClick={onAddContact}><Icon name="userPlus" size={17} />添加联系人</button>
          </div>
        </div>

        <div className="search-field">
          <Icon name="search" size={15} />
          <input
            ref={searchRef}
            type="search"
            aria-label="搜索会话或房间"
            placeholder="搜索会话或房间"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
              if (e.key === "Escape") setQuery("");
              if (e.key === "ArrowDown") {
                const firstBtn = listRef.current?.querySelector<HTMLButtonElement>(SIDEBAR_NAV_SELECTOR);
                if (firstBtn) {
                  e.preventDefault();
                  firstBtn.focus();
                }
              }
              if (e.key === "Enter" && search) {
                if (visible.length) setView(visible[0].target);
                else if (showUnknown) setView({ type: "unknown" });
              }
            }}
          />
          {query && (
            <button type="button" className="icon-button" aria-label="清空搜索" onClick={() => { setQuery(""); searchRef.current?.focus(); }}>
              <Icon name="x" size={15} />
            </button>
          )}
        </div>

        <h2 className="px-4 pb-1 pt-3 text-xs font-semibold tracking-wide text-muted">会话</h2>
        {(hiddenPrefsCorrupted || sortPrefsCorrupted) && (
          <div
            className="mx-3 mb-2 rounded-xl border border-danger/30 bg-blush/50 p-2.5 text-xs leading-5 text-ink space-y-1.5"
            role="alert"
            data-testid="sidebar-prefs-corrupted-banner"
          >
            <p className="font-medium text-danger">
              {hiddenPrefsCorrupted
                ? "本机隐藏列表读取失败：已暂隐消息与预览以防已隐藏内容重现，原密文已保留。"
                : "会话排序偏好读取失败：已暂停自动保存以保护原数据（不影响已隐藏消息）。"}
            </p>
            <div className="flex flex-wrap gap-1.5">
              {typeof retryLoadConversationPreferences === "function" && (
                <button
                  type="button"
                  className="quiet-action text-xs text-ink"
                  disabled={recoveringPrefs}
                  onClick={async () => {
                    setRecoveringPrefs(true);
                    try {
                      const res = await retryLoadConversationPreferences();
                      if (hiddenPrefsCorrupted ? res.hiddenOk : res.sortOk) {
                        toast("已恢复本地偏好数据", "success");
                      } else {
                        toast("重试读取仍失败，原加密数据已保留", "error");
                      }
                    } finally {
                      setRecoveringPrefs(false);
                    }
                  }}
                >
                  {recoveringPrefs ? "重试中…" : "重试读取"}
                </button>
              )}
              {typeof resetCorruptedPreferences === "function" && (
                <button
                  type="button"
                  className="quiet-action text-xs text-danger"
                  disabled={recoveringPrefs}
                  onClick={() => setConfirmResetPrefsScope(hiddenPrefsCorrupted ? "hidden" : "sort")}
                >
                  {hiddenPrefsCorrupted ? "重置隐藏列表" : "重置排序偏好"}
                </button>
              )}
            </div>
          </div>
        )}
        <nav className="conversation-list" ref={listRef} onKeyDown={handleListKeyDown}>
          {visible.length === 0 && !showUnknown && (
            <div className="sidebar-empty" role="status">
              {search ? "没有找到匹配的会话" : (
                <>
                  <PigeonIcon />
                  <p>还没有会话</p>
                  <FirstEntryPaths
                    compact
                    onReceivedInvite={onJoin}
                    onDeployRelay={onDeployRelay ?? onServerSettings}
                    onOfflineExchange={onOfflineExchange ?? onAddContact}
                  />
                </>
              )}
            </div>
          )}
          {visible.map((conv, index) => {
            const isArchived = prefs.archived.has(conv.convKey);
            const { convKey, target, title, active, endpoint, preview, createdAt, verified, online, relay, unread } = conv;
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
            // 视觉降噪：常规在线的默认私人中继会话使用极轻状态文案，仅独立节点/离线/异常/待审批使用彩色徽章
            const isCalmRelay = !endpoint && relay && status === "online" && pendingCount === 0;
            return (
              <React.Fragment key={convKey}>
              {index === visible.length - archivedCount && archiveToggle()}
              {isArchived && !showArchives ? null :
              <button
                type="button"
                className="conversation"
                aria-current={active ? "page" : undefined}
                onClick={() => setView(target)}
                onKeyDown={event => {
                  if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) {
                    event.preventDefault();
                    const rect = event.currentTarget.getBoundingClientRect();
                    setCtxMenu({ x: rect.left, y: rect.bottom, conv, anchorEl: event.currentTarget });
                  }
                }}
                onContextMenu={(event) => {
                  event.preventDefault();
                  setCtxMenu({ x: event.clientX, y: event.clientY, conv, anchorEl: event.currentTarget });
                }}
                onTouchStart={(event) => {
                  if (event.touches.length !== 1) return;
                  const t = event.touches[0];
                  const anchorEl = event.currentTarget;
                  window.clearTimeout(longPressTimer.current);
                  longPressTimer.current = window.setTimeout(() => {
                    setCtxMenu({ x: t.clientX, y: t.clientY, conv, anchorEl });
                  }, 520);
                }}
                onTouchMove={() => window.clearTimeout(longPressTimer.current)}
                onTouchEnd={() => window.clearTimeout(longPressTimer.current)}
                onTouchCancel={() => window.clearTimeout(longPressTimer.current)}
              >
                <span className="relative">
                  {target.type === "room" ? <span className="waiting-avatar"><Icon name="mail" size={19} /></span> : <Avatar name={title} group={group} size={40} />}
                  {online && <span className="presence" role="img" aria-label="对方在线" title="对方在线" />}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5">
                    <span className={`truncate text-[0.9375rem] ${unread > 0 ? "font-semibold text-ink" : "font-medium text-ink"}`}>{title}</span>
                    {prefs.pinned.has(convKey) && <span className="text-xs text-clay shrink-0">置顶</span>}
                    {verified && <span className="text-safe" role="img" aria-label="已验证身份" title="已验证身份"><Icon name="verified" size={14} /></span>}
                    <time className="ml-auto shrink-0 text-xs text-muted">{shortTime(createdAt)}</time>
                  </span>
                  <span className="my-0.5 flex items-center gap-2">
                    <span className={`min-w-0 flex-1 truncate text-[0.8125rem] ${unread > 0 ? "font-medium text-ink" : "text-body"}`}>{preview}</span>
                    {unread > 0 && (
                      <span className="unread-badge" aria-label={`${unread} 条未读消息`}>
                        {unread > 99 ? "99+" : unread}
                      </span>
                    )}
                  </span>
                  {isCalmRelay ? (
                    <span className="channel-quiet">
                      <span className="dot" data-status="online" />
                      <span>{label}</span>
                    </span>
                  ) : (
                    <span className="channel" data-transport={transport} title={endpoint?.name}>
                      <span className="dot" data-status={status} />{label}
                      {endpoint && status !== "online" && <span> · {roomStatusLabel[status]}</span>}
                      {pendingCount > 0 && <span className="pending-badge">{pendingCount} 条待审批</span>}
                    </span>
                  )}
                </span>
              </button>}
              </React.Fragment>
            );
          })}
          {showUnknown && (
            <button type="button" className="conversation" aria-current={view?.type === "unknown" ? "page" : undefined} onClick={() => setView({ type: "unknown" })}>
              <Icon name="inbox" className="text-clay" size={20} />
              <span>未识别的密文（{unknownCount}）</span>
            </button>
          )}
        </nav>

        <footer className="sidebar-footer">
          {partials.length > 0 && <p className="pb-2 text-center text-xs text-clay tabular-nums">{partials.length} 条消息在等待剩余密文块</p>}
          <button
            type="button"
            className="relay-action"
            data-relay-status={relayDisplayState}
            onClick={onServerSettings}
            title={
              relayDisplayState === "error" && relayError
                ? `私人中继连接失败：${relayError}`
                : "私人中继设置（推荐 Cloudflare Workers）"
            }
          >
            <Icon name="globe" size={15} />私人中继
            <span className="dot ml-auto" data-status={relayDisplayState} />
            <span className="min-w-0 truncate">
              {relayDisplayState === "online" && relayServerName ? relayServerName : roomStatusLabel[relayDisplayState]}
            </span>
            <Icon name="chevronDown" className="-rotate-90" size={14} />
          </button>
        </footer>
      </aside>
      <div
        className="sidebar-resizer"
        role="separator"
        tabIndex={0}
        aria-orientation="vertical"
        aria-label="调整边栏宽度"
        aria-valuemin={MIN_SIDEBAR_WIDTH}
        aria-valuemax={MAX_SIDEBAR_WIDTH}
        aria-valuenow={width}
        aria-valuetext={`${width} 像素`}
        data-dragging={resizing ? "true" : undefined}
        onPointerDown={startResize}
        onKeyDown={(event) => {
          let next: number | null = null;
          if (event.key === "ArrowLeft") next = Math.max(MIN_SIDEBAR_WIDTH, width - 16);
          else if (event.key === "ArrowRight") next = Math.min(MAX_SIDEBAR_WIDTH, width + 16);
          else if (event.key === "Home") next = MIN_SIDEBAR_WIDTH;
          else if (event.key === "End") next = MAX_SIDEBAR_WIDTH;
          else if (event.key === "Enter" || event.key === " ") next = DEFAULT_SIDEBAR_WIDTH;
          if (next === null) return;
          event.preventDefault();
          setWidth(next);
          try {
            if (next === DEFAULT_SIDEBAR_WIDTH) localStorage.removeItem(SIDEBAR_WIDTH_KEY);
            else localStorage.setItem(SIDEBAR_WIDTH_KEY, String(next));
          } catch {
            // 忽略
          }
        }}
        onDoubleClick={() => {
          setWidth(DEFAULT_SIDEBAR_WIDTH);
          try {
            localStorage.removeItem(SIDEBAR_WIDTH_KEY);
          } catch {
            // 忽略
          }
        }}
      />
      {ctxMenu && (
        <ContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          anchorEl={ctxMenu.anchorEl}
          items={buildContextMenuItems(ctxMenu.conv)}
          label="会话操作"
          onClose={() => setCtxMenu(null)}
        />
      )}
      {confirmResetPrefsScope && typeof resetCorruptedPreferences === "function" && (
        <ConfirmDialog
          title={confirmResetPrefsScope === "hidden" ? "确认重置本机隐藏列表？" : "确认重置会话排序偏好？"}
          description={
            confirmResetPrefsScope === "hidden"
              ? "重置后将清空损坏的本机隐藏记录，此前仅在本机隐藏的消息会重新可见。若希望保留隐藏状态，请取消并稍后重试读取。"
              : "重置后将清空损坏的置顶与归档设置，但不会影响本机已隐藏的消息。"
          }
          action="确认重置"
          onClose={() => setConfirmResetPrefsScope(null)}
          onConfirm={async () => {
            await resetCorruptedPreferences(confirmResetPrefsScope);
            toast(confirmResetPrefsScope === "hidden" ? "已重置本机隐藏列表" : "已重置会话排序偏好", "info");
          }}
        />
      )}
      {confirmRemoveConv && (
        <ConfirmDialog
          title={
            confirmRemoveConv.target.type === "group"
              ? `退出群聊「${confirmRemoveConv.title}」？`
              : confirmRemoveConv.target.type === "room"
                ? `移除房间「${confirmRemoveConv.title}」？`
                : `删除联系人「${confirmRemoveConv.title}」？`
          }
          description={
            confirmRemoveConv.target.type === "group"
              ? confirmRemoveConv.endpoint
                ? "退出后将向该独立房间节点注销席位，默认保留本机聊天记录。"
                : "退出后将通知私人中继离群，收到确认后从本机移除该群组及聊天记录，且不再接收该群新消息。"
              : confirmRemoveConv.target.type === "room"
                ? "移除后将断开该独立房间连接并删除本机节点配置。"
                : "删除后将移除该联系人及本机对应聊天记录，此操作不可撤销。"
          }
          checkboxLabel={
            confirmRemoveConv.target.type === "group" && confirmRemoveConv.endpoint
              ? "同时删除本机群聊天记录"
              : undefined
          }
          checkboxChecked={deleteGroupHistory}
          onCheckboxChange={setDeleteGroupHistory}
          action={
            confirmRemoveConv.target.type === "group"
              ? "确认退出"
              : confirmRemoveConv.target.type === "room"
                ? "确认移除"
                : "确认删除"
          }
          onConfirm={async () => {
            const t = confirmRemoveConv.target;
            if (t.type === "chat" && deleteContact) {
              await deleteContact(t.contactId);
            } else if (t.type === "group" && leaveGroup) {
              if (confirmRemoveConv.endpoint) {
                await leaveGroup(t.groupId, { leaveServer: true, deleteHistory: deleteGroupHistory });
              } else {
                await leaveGroup(t.groupId);
              }
            } else if (t.type === "room" && confirmRemoveConv.endpoint && removeRoomEndpoint) {
              await removeRoomEndpoint(confirmRemoveConv.endpoint.id);
            }
          }}
          onClose={() => {
            setDeleteGroupHistory(false);
            setConfirmRemoveConv(null);
          }}
        />
      )}
    </div>
  );
}
