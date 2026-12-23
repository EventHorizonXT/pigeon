// 根组件：引导页 / 主布局 / 解锁弹窗 / 单栈模态调度 / 全局快捷键 / 未读计数
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { StoreProvider, useStore, type View } from "./lib/store";
import Onboarding from "./components/Onboarding";
import Sidebar from "./components/Sidebar";
import ChatView from "./components/ChatView";
import SettingsView from "./components/SettingsView";
import UnknownView from "./components/UnknownView";
import AddContactModal from "./components/AddContactModal";
import UnlockModal from "./components/UnlockModal";
import ServerModal from "./components/ServerModal";
import CreateRoomModal from "./components/CreateRoomModal";
import JoinRoomModal from "./components/JoinRoomModal";
import RoomWaitingView from "./components/RoomWaitingView";
import HistorySyncModal from "./components/HistorySyncModal";
import { BackButton, Icon, PigeonIcon, Spinner, Toasts } from "./components/common";
import type { ParsedRoomInvite } from "./lib/roomInvite";
import { BACK_PRIORITY, useBackHandler, useBackNavigationBridge } from "./lib/backNavigation";

function activeConvKey(view: View): string | null {
  if (!view) return null;
  if (view.type === "chat") return `chat:${view.contactId}`;
  if (view.type === "group") return `group:${view.groupId}`;
  return null;
}

function MainArea({
  onJoin,
  onAddContact,
  sidebarCollapsed,
  onExpandSidebar,
}: {
  onJoin: () => void;
  onAddContact: () => void;
  sidebarCollapsed: boolean;
  onExpandSidebar: () => void;
}) {
  const { view, contacts, groups, roomEndpoints } = useStore();
  // 仅保存在解锁期间的组件内存中。发送完成时只清空原会话中未被继续编辑的内容。
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  function draftFor(key: string) {
    return {
      input: drafts[key] ?? "",
      setInput(value: React.SetStateAction<string>) {
        setDrafts((current) => {
          const next = typeof value === "function" ? value(current[key] ?? "") : value;
          if (next) return { ...current, [key]: next };
          const { [key]: removed, ...remaining } = current;
          return remaining;
        });
      },
    };
  }
  if (view?.type === "settings") return <SettingsView />;
  if (view?.type === "unknown") return <UnknownView onAddContact={onAddContact} />;
  if (view?.type === "room") {
    const endpoint = roomEndpoints.find((room) => room.id === view.endpointId);
    if (endpoint) return <RoomWaitingView key={endpoint.id} endpoint={endpoint} />;
  }
  if (view?.type === "chat") {
    const contact = contacts.find((c) => c.id === view.contactId);
    if (contact) {
      const key = `c:${contact.id}:${contact.createdAt}`;
      return (
        <ChatView
          key={key}
          contact={contact}
          preferredEndpointId={view.endpointId}
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={onExpandSidebar}
          {...draftFor(key)}
        />
      );
    }
  }
  if (view?.type === "group") {
    const group = groups.find((g) => g.id === view.groupId);
    if (group) {
      const key = `g:${group.id}:${group.createdAt}`;
      return (
        <ChatView
          key={key}
          group={group}
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={onExpandSidebar}
          {...draftFor(key)}
        />
      );
    }
  }
  return (
    <div className="landing">
      <div className="flex items-center gap-2">
        {sidebarCollapsed && (
          <button
            type="button"
            className="icon-button sidebar-collapse-btn"
            aria-label="显示边栏"
            title="显示边栏 (⌃⌘S)"
            onClick={onExpandSidebar}
          >
            <Icon name="sidebar" size={18} />
          </button>
        )}
        {view && <BackButton always />}
      </div>
      <div className="mx-auto my-auto max-w-md text-center">
        <PigeonIcon />
        <h1>密鸽 Pigeon</h1>
        <p className="prose-copy">
          {contacts.length || groups.length || roomEndpoints.length
            ? "选择一段会话，继续你们的加密通信。"
            : "你可以在侧栏新建房间，也可以加入已有房间或添加联系人。"}
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <button type="button" className="button primary" onClick={onJoin}><Icon name="link" size={16} />加入加密房间</button>
          <button type="button" className="button secondary" onClick={onAddContact}><Icon name="userPlus" size={16} />添加联系人</button>
        </div>
      </div>
    </div>
  );
}

type Panel = "add" | "create" | "server" | { join: Partial<ParsedRoomInvite> } | null;

function AppInner() {
  const {
    ready, initState, initError, retryInit, pendingWipeUnbound, dismissStalePendingWipe,
    hasIdentity, unlocked, view, setView, toast, lock,
    contacts, groups, roomEndpoints, messages,
  } = useStore();
  const [panel, setPanel] = useState<Panel>(null);
  // 单栈 Sheet：在新建房间/添加联系人内打开私人中继时，挂起原 Sheet（不叠加两个打开的 <dialog>）并保留原草稿
  const [serverSubOpen, setServerSubOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // 内存态未读计数（仅追踪解锁后各会话已读到的入站消息数；锁屏立即清零）
  const [seenInbound, setSeenInbound] = useState<Record<string, number>>({});
  const initializedUnreadRef = useRef(false);

  const close = () => {
    setServerSubOpen(false);
    setPanel(null);
  };
  const join = () => {
    setServerSubOpen(false);
    setPanel({ join: {} });
  };
  const add = () => {
    setServerSubOpen(false);
    setPanel("add");
  };
  const server = () => {
    setServerSubOpen(false);
    setPanel("server");
  };
  const openServerFromChild = () => setServerSubOpen(true);
  const closeServerFromChild = () => setServerSubOpen(false);

  useBackNavigationBridge({
    onRootBackPrompt: () => toast("再按一次返回桌面", "info"),
  });

  useBackHandler(ready && initState !== "error" && hasIdentity && unlocked && !!view, () => setView(null), {
    priority: BACK_PRIORITY.VIEW,
  });

  // P1-02: 锁定或身份清空时立即清除包含邀请链接/口令的弹窗面板状态、设置页记忆与内存态未读计数
  useEffect(() => {
    if (!unlocked || !hasIdentity) {
      setPanel(null);
      setServerSubOpen(false);
      setSeenInbound({});
      initializedUnreadRef.current = false;
      try {
        sessionStorage.removeItem("pigeon.settings.lastTab");
      } catch {
        // 忽略无 sessionStorage 环境
      }
    }
  }, [unlocked, hasIdentity]);

  // 计算每个会话当前的入站消息数量
  const inboundTotals = useMemo(() => {
    const map: Record<string, number> = {};
    if (!unlocked) return map;
    for (const c of contacts) {
      const list = messages[String(c.id)] ?? [];
      map[`chat:${c.id}`] = list.reduce((n, m) => n + (m.direction === "in" ? 1 : 0), 0);
    }
    for (const g of groups) {
      const list = messages[g.id] ?? [];
      map[`group:${g.id}`] = list.reduce((n, m) => n + (m.direction === "in" ? 1 : 0), 0);
    }
    return map;
  }, [unlocked, contacts, groups, messages]);

  // 首次解锁加载完毕时，将既有历史消息记为已读基准，随后新到达的入站消息计入未读
  useEffect(() => {
    if (!unlocked || !ready) return;
    if (!initializedUnreadRef.current) {
      initializedUnreadRef.current = true;
      setSeenInbound(inboundTotals);
      return;
    }
    const curKey = activeConvKey(view);
    if (curKey && inboundTotals[curKey] !== undefined) {
      setSeenInbound((prev) => (prev[curKey] === inboundTotals[curKey] ? prev : { ...prev, [curKey]: inboundTotals[curKey] }));
    }
  }, [unlocked, ready, view, inboundTotals]);

  const markRead = useCallback((convKey: string) => {
    setSeenInbound((prev) => ({ ...prev, [convKey]: inboundTotals[convKey] ?? 0 }));
  }, [inboundTotals]);

  const unreadCounts = useMemo(() => {
    const curKey = activeConvKey(view);
    const out: Record<string, number> = {};
    for (const [k, total] of Object.entries(inboundTotals)) {
      if (k === curKey) {
        out[k] = 0;
      } else {
        const seen = seenInbound[k] ?? total;
        out[k] = Math.max(0, total - seen);
      }
    }
    return out;
  }, [inboundTotals, seenInbound, view]);

  // 动态窗口标题（HIG 工具栏规范：反映当前视图，锁屏态不泄露任何会话名）
  useEffect(() => {
    if (typeof document === "undefined") return;
    if (!hasIdentity || !unlocked) {
      document.title = "密鸽";
      return;
    }
    if (view?.type === "settings") {
      document.title = "设置 — 密鸽";
    } else if (view?.type === "unknown") {
      document.title = "未识别的密文 — 密鸽";
    } else if (view?.type === "chat") {
      const c = contacts.find((x) => x.id === view.contactId);
      document.title = c ? c.name : "密鸽";
    } else if (view?.type === "group") {
      const g = groups.find((x) => x.id === view.groupId);
      document.title = g ? g.name : "密鸽";
    } else if (view?.type === "room") {
      const ep = roomEndpoints.find((x) => x.id === view.endpointId);
      document.title = ep ? ep.name : "密鸽";
    } else {
      document.title = "密鸽";
    }
  }, [hasIdentity, unlocked, view, contacts, groups, roomEndpoints]);

  // 全局 Apple HIG 标准键盘快捷键（仅解锁后响应）
  useEffect(() => {
    if (!ready || !hasIdentity || !unlocked) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      const mod = event.metaKey || event.ctrlKey;
      if (!mod) return;
      const key = event.key.toLowerCase();

      // ⇧⌘L 立即锁定（最高优先级，即使当前打开了弹窗或灯箱也可随时锁屏）
      if (key === "l" && event.shiftKey && !event.altKey) {
        event.preventDefault();
        lock();
        return;
      }
      // 有模态框或灯箱处于活动状态时，避免后台快捷键穿透或叠加第二个弹窗
      if (panel || serverSubOpen || document.querySelector("dialog[open], .lightbox-overlay")) {
        return;
      }
      // ⌘, 打开/切换设置
      if (event.key === "," && !event.shiftKey && !event.altKey) {
        event.preventDefault();
        setView(view?.type === "settings" ? null : { type: "settings" });
        return;
      }
      // ⌘K 或 ⌥⌘F 聚焦搜索
      if ((key === "k" && !event.shiftKey && !event.altKey) || (key === "f" && event.altKey && !event.shiftKey)) {
        event.preventDefault();
        setSidebarCollapsed(false);
        requestAnimationFrame(() => searchInputRef.current?.focus());
        return;
      }
      // ⌘N 新建房间
      if (key === "n" && !event.shiftKey && !event.altKey) {
        event.preventDefault();
        setServerSubOpen(false);
        setPanel("create");
        return;
      }
      // ⇧⌘J 加入房间
      if (key === "j" && event.shiftKey && !event.altKey) {
        event.preventDefault();
        setServerSubOpen(false);
        setPanel({ join: {} });
        return;
      }
      // ⌘I 切换当前会话详情检查器
      if (key === "i" && !event.shiftKey && !event.altKey && (view?.type === "chat" || view?.type === "group")) {
        event.preventDefault();
        window.dispatchEvent(new CustomEvent("pigeon:toggle-inspector"));
        return;
      }
      // ⌃⌘S（macOS）或 ⇧⌘B 切换边栏显示/隐藏
      if ((event.ctrlKey && event.metaKey && key === "s") || (mod && event.shiftKey && key === "b")) {
        event.preventDefault();
        setSidebarCollapsed((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [ready, hasIdentity, unlocked, view, setView, lock, panel, serverSubOpen]);

  let content: React.ReactNode;
  if (!ready || initState === "loading") {
    content = (
      <div className="landing items-center justify-center gap-2.5 text-muted" role="status">
        <Spinner />
        <span>正在打开密鸽…</span>
      </div>
    );
  } else if (initState === "error") {
    content = (
      <main className="landing items-center justify-center" aria-label="本机存储读取异常">
        <div className="mx-auto my-auto max-w-md text-center" role="alert">
          <PigeonIcon />
          <h1>无法读取本机身份存储</h1>
          <p className="prose-copy mt-2">
            本机数据库暂时不可访问，为防止误覆盖已有身份，已暂停进入引导页。
          </p>
          {initError && <p className="error mt-3 text-left">{initError}</p>}
          <div className="mt-6 flex flex-wrap justify-center gap-3">
            <button type="button" className="button primary" onClick={retryInit}>
              <Icon name="refresh" size={16} />重新读取
            </button>
            {pendingWipeUnbound && (
              <button type="button" className="button secondary" onClick={dismissStalePendingWipe}>
                忽略旧清理标记并继续打开
              </button>
            )}
          </div>
        </div>
      </main>
    );
  } else if (!hasIdentity) {
    content = <Onboarding />;
  } else if (!unlocked) {
    content = <UnlockModal />;
  } else {
    content = (
      <div className="workspace" data-selected={!!view}>
        <Sidebar
          onAddContact={add}
          onCreateRoom={() => { setServerSubOpen(false); setPanel("create"); }}
          onServerSettings={server}
          onJoin={join}
          searchInputRef={searchInputRef}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
          unreadCounts={unreadCounts}
          onMarkRead={markRead}
        />
        <main className="main-pane">
          <MainArea
            onJoin={join}
            onAddContact={add}
            sidebarCollapsed={sidebarCollapsed}
            onExpandSidebar={() => setSidebarCollapsed(false)}
          />
        </main>
        {panel === "add" && (
          <AddContactModal
            suspended={serverSubOpen}
            onClose={close}
            onOpenServerSettings={openServerFromChild}
            onAdded={(contact) => { close(); setView({ type: "chat", contactId: contact.id }); }}
          />
        )}
        {panel === "create" && (
          <CreateRoomModal
            suspended={serverSubOpen}
            onClose={close}
            onOpenServerSettings={openServerFromChild}
            onJoin={(invite) => { setServerSubOpen(false); setPanel({ join: invite }); }}
          />
        )}
        {(panel === "server" || serverSubOpen) && (
          <ServerModal onClose={serverSubOpen ? closeServerFromChild : close} />
        )}
        {panel && typeof panel === "object" && <JoinRoomModal initial={panel.join} onClose={close} />}
        <HistorySyncModal />
      </div>
    );
  }

  return (
    <>
      {content}
      <Toasts />
    </>
  );
}

// RoomClient 以实例方法调用请求函数。浏览器的原生 fetch 需要 Window 上下文。
const roomFetch: typeof fetch = (input, init) => window.fetch(input, init);

export default function App() {
  return (
    <StoreProvider roomFetch={roomFetch}>
      <AppInner />
    </StoreProvider>
  );
}
