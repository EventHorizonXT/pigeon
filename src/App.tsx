// 根组件：引导页 / 主布局 / 解锁弹窗
import React, { useEffect, useState } from "react";
import { StoreProvider, useStore } from "./lib/store";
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
import { BackButton, Icon, PigeonIcon, Toasts } from "./components/common";
import type { ParsedRoomInvite } from "./lib/roomInvite";
import { BACK_PRIORITY, useBackHandler, useBackNavigationBridge } from "./lib/backNavigation";

function MainArea({ onJoin, onAddContact }: { onJoin: () => void; onAddContact: () => void }) {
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
      return <ChatView key={key} contact={contact} preferredEndpointId={view.endpointId} {...draftFor(key)} />;
    }
  }
  if (view?.type === "group") {
    const group = groups.find((g) => g.id === view.groupId);
    if (group) {
      const key = `g:${group.id}:${group.createdAt}`;
      return <ChatView key={key} group={group} {...draftFor(key)} />;
    }
  }
  return (
    <div className="landing">
      {view && <BackButton always />}
      <div className="mx-auto my-auto max-w-md text-center">
        <PigeonIcon />
        <h1>密鸽 Pigeon</h1>
        <p className="prose-copy">
          {contacts.length || groups.length || roomEndpoints.length
            ? "选择一段会话，继续你们的加密通信。"
            : "你可以在侧栏新建房间，也可以加入已有房间或添加联系人。"}
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <button className="button primary" onClick={onJoin}><Icon name="link" size={16} />加入加密房间</button>
          <button className="button secondary" onClick={onAddContact}><Icon name="userPlus" size={16} />添加联系人</button>
        </div>
      </div>
    </div>
  );
}

type Panel = "add" | "create" | "server" | { join: Partial<ParsedRoomInvite> } | null;

function AppInner() {
  const { ready, initState, initError, retryInit, pendingWipeUnbound, dismissStalePendingWipe, hasIdentity, unlocked, view, setView, toast } = useStore();
  const [panel, setPanel] = useState<Panel>(null);
  const close = () => setPanel(null);
  const join = () => setPanel({ join: {} });
  const add = () => setPanel("add");
  const server = () => setPanel("server");

  useBackNavigationBridge({
    onRootBackPrompt: () => toast("再按一次返回桌面", "info"),
  });

  useBackHandler(ready && initState !== "error" && hasIdentity && unlocked && !!view, () => setView(null), {
    priority: BACK_PRIORITY.VIEW,
  });

  // P1-02: 锁定或身份清空时立即清除包含邀请链接/口令的弹窗面板状态
  useEffect(() => {
    if (!unlocked || !hasIdentity) {
      setPanel(null);
    }
  }, [unlocked, hasIdentity]);

  let content: React.ReactNode;
  if (!ready || initState === "loading") {
    content = (
      <div className="landing items-center justify-center text-muted" role="status">
        正在打开密鸽…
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
              <button type="button" className="button" onClick={dismissStalePendingWipe}>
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
          onCreateRoom={() => setPanel("create")}
          onServerSettings={server}
          onJoin={join}
        />
        <main className="main-pane">
          <MainArea onJoin={join} onAddContact={add} />
        </main>
        {panel === "add" && (
          <AddContactModal onClose={close} onAdded={(contact) => { close(); setView({ type: "chat", contactId: contact.id }); }} />
        )}
        {panel === "create" && <CreateRoomModal onClose={close} onJoin={(invite) => setPanel({ join: invite })} />}
        {panel === "server" && <ServerModal onClose={close} />}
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
