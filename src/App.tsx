// 根组件：引导页 / 主布局 / 解锁弹窗 / 单栈模态调度 / 全局快捷键 / 未读计数与未读定位锚点
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { StoreProvider, useStore, type View } from "./lib/store";
import type { Message } from "./lib/types";
import {
  computeUnreadForConversation,
  isMessageAfterWatermark,
  maxWatermark,
  mergeBackfilledUnreadWatermark,
  watermarkForMessages,
  watermarksEqual,
  ZERO_READ_WATERMARK,
  type ReadWatermarkMap,
  type UnreadAnchor,
} from "./lib/messageOrdering";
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
import { BackButton, Icon, ModalSuspendProvider, PigeonIcon, Spinner, ToastQueueProvider, Toasts } from "./components/common";
import type { ParsedRoomInvite } from "./lib/roomInvite";
import { BACK_PRIORITY, useBackHandler, useBackNavigationBridge } from "./lib/backNavigation";

const OFFLINE_BURST_AGE_MS = 15_000;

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
  activeUnreadAnchor,
  onFollowLatestChange,
  historySyncOpen,
}: {
  onJoin: () => void;
  onAddContact: () => void;
  sidebarCollapsed: boolean;
  onExpandSidebar: () => void;
  activeUnreadAnchor: UnreadAnchor | null;
  onFollowLatestChange: (following: boolean) => void;
  historySyncOpen: boolean;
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
      const convKey = `chat:${contact.id}`;
      return (
        <ChatView
          key={key}
          contact={contact}
          preferredEndpointId={view.endpointId}
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={onExpandSidebar}
          unreadAnchor={activeUnreadAnchor?.convKey === convKey ? activeUnreadAnchor : null}
          onFollowLatestChange={onFollowLatestChange}
          historySyncOpen={historySyncOpen}
          {...draftFor(key)}
        />
      );
    }
  }
  if (view?.type === "group") {
    const group = groups.find((g) => g.id === view.groupId);
    if (group) {
      const key = `g:${group.id}:${group.createdAt}`;
      const convKey = `group:${group.id}`;
      return (
        <ChatView
          key={key}
          group={group}
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={onExpandSidebar}
          unreadAnchor={activeUnreadAnchor?.convKey === convKey ? activeUnreadAnchor : null}
          onFollowLatestChange={onFollowLatestChange}
          historySyncOpen={historySyncOpen}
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

export function AppInner() {
  const store = useStore();
  const {
    ready, initState, initError, retryInit, pendingWipeUnbound, dismissStalePendingWipe,
    hasIdentity, unlocked, view, setView, toast, lock,
    contacts, groups, roomEndpoints, messages,
    incomingHistorySync, outgoingHistorySync,
  } = store;
  const historySyncOpen = Boolean(incomingHistorySync || outgoingHistorySync);
  const hasStoreWatermarks =
    typeof store.markConversationRead === "function" && store.readWatermarks !== undefined;
  const storeReadWatermarks = store.readWatermarks;
  const storeReadWatermarksReady = store.readWatermarksReady ?? true;
  const storeMarkConversationRead = store.markConversationRead;
  const storeRecordBackfilledUnread = store.recordBackfilledUnread;
  const storeIsHistorySyncedMessageId = store.isHistorySyncedMessageId;

  const [panel, setPanel] = useState<Panel>(null);
  // 单栈 Sheet：在新建房间/添加联系人内打开私人中继时，挂起原 Sheet（不叠加两个打开的 <dialog>）并保留原草稿
  const [serverSubOpen, setServerSubOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // 未读已读水位（真实环境由 Store 加密持久化；无 Store 持久化字段的模拟单测自动降级至组件内存水位）
  const [fallbackWatermarks, setFallbackWatermarks] = useState<ReadWatermarkMap>({});
  const effectiveWatermarks = hasStoreWatermarks ? storeReadWatermarks : fallbackWatermarks;
  const watermarksReady = hasStoreWatermarks ? storeReadWatermarksReady : true;
  const [activeUnreadAnchor, setActiveUnreadAnchor] = useState<UnreadAnchor | null>(null);
  const [isActiveChatFollowingLatest, setIsActiveChatFollowingLatest] = useState(true);
  const initializedUnreadRef = useRef(false);
  const prevActiveKeyRef = useRef<string | null>(null);
  const prevMsgIdsByConvRef = useRef<Map<string, Set<number>>>(new Map());
  const activeVisitUnreadIdsRef = useRef<Set<number>>(new Set());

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

  // P1-02: 锁定或身份清空时立即清除包含邀请链接/口令的弹窗面板状态、设置页记忆与内存态未读锚点
  useEffect(() => {
    if (!unlocked || !hasIdentity) {
      setPanel(null);
      setServerSubOpen(false);
      setFallbackWatermarks({});
      setActiveUnreadAnchor(null);
      setIsActiveChatFollowingLatest(true);
      initializedUnreadRef.current = false;
      prevActiveKeyRef.current = null;
      prevMsgIdsByConvRef.current.clear();
      activeVisitUnreadIdsRef.current.clear();
      try {
        sessionStorage.removeItem("pigeon.settings.lastTab");
      } catch {
        // 忽略无 sessionStorage 环境
      }
    }
  }, [unlocked, hasIdentity]);

  // 按 convKey 汇总所有活跃会话的消息列表
  const convMessagesMap = useMemo(() => {
    const map: Record<string, Message[]> = {};
    if (!unlocked) return map;
    for (const c of contacts) {
      map[`chat:${c.id}`] = messages[String(c.id)] ?? [];
    }
    for (const g of groups) {
      map[`group:${g.id}`] = messages[g.id] ?? [];
    }
    return map;
  }, [unlocked, contacts, groups, messages]);

  const markRead = useCallback(
    (convKey: string, explicitList?: Message[]) => {
      const list = explicitList ?? convMessagesMap[convKey] ?? [];
      const wm = watermarkForMessages(list);
      if (hasStoreWatermarks && storeMarkConversationRead) {
        storeMarkConversationRead(convKey, wm);
      } else {
        setFallbackWatermarks((prev) => {
          const next = maxWatermark(prev[convKey], wm);
          if (watermarksEqual(prev[convKey], next)) return prev;
          return { ...prev, [convKey]: next };
        });
      }
    },
    [convMessagesMap, hasStoreWatermarks, storeMarkConversationRead],
  );

  const recordBackfilled = useCallback(
    (convKey: string, msgIds: number[]) => {
      if (msgIds.length === 0) return;
      if (hasStoreWatermarks && storeRecordBackfilledUnread) {
        storeRecordBackfilledUnread(convKey, msgIds);
      } else {
        setFallbackWatermarks((prev) => {
          const next = mergeBackfilledUnreadWatermark(prev[convKey], msgIds);
          if (watermarksEqual(prev[convKey], next)) return prev;
          return { ...prev, [convKey]: next };
        });
      }
    },
    [hasStoreWatermarks, storeRecordBackfilledUnread],
  );

  // 同步追踪会话切换、进会话未读定位快照、已打开会话的离线突发消息以及非当前会话的回填未读
  useLayoutEffect(() => {
    if (!unlocked || !ready || !watermarksReady) return;

    const curKey = activeConvKey(view);

    // 1. 首次解锁/就绪初始化基线快照
    if (!initializedUnreadRef.current) {
      initializedUnreadRef.current = true;
      prevActiveKeyRef.current = curKey;
      const initialIds = new Map<string, Set<number>>();
      for (const [k, list] of Object.entries(convMessagesMap)) {
        initialIds.set(k, new Set(list.map((m) => m.id)));
      }
      prevMsgIdsByConvRef.current = initialIds;

      if (!hasStoreWatermarks) {
        const initWm: ReadWatermarkMap = {};
        for (const [k, list] of Object.entries(convMessagesMap)) {
          initWm[k] = watermarkForMessages(list);
        }
        setFallbackWatermarks(initWm);
        return;
      }

      if (curKey && convMessagesMap[curKey]) {
        const curList = convMessagesMap[curKey];
        const info = computeUnreadForConversation(curList, effectiveWatermarks[curKey]);
        if (info.unreadCount > 0 && info.firstUnreadMsgId !== null) {
          activeVisitUnreadIdsRef.current = new Set(info.unreadIds);
          setActiveUnreadAnchor({
            convKey: curKey,
            firstUnreadMsgId: info.firstUnreadMsgId,
            unreadCount: info.unreadCount,
          });
        } else {
          activeVisitUnreadIdsRef.current.clear();
          setActiveUnreadAnchor(null);
        }
        markRead(curKey, curList);
      }
      return;
    }

    // 2. 对比各会话新增入站消息（排除多端历史同步导入的旧消息，防止误亮未读或弹出未读分隔条）
    const newlyAddedInboundByConv = new Map<string, Message[]>();
    const nextIdsMap = new Map<string, Set<number>>();
    for (const [k, list] of Object.entries(convMessagesMap)) {
      const prevIds = prevMsgIdsByConvRef.current.get(k);
      const nextIds = new Set<number>();
      const addedIn: Message[] = [];
      for (const m of list) {
        nextIds.add(m.id);
        if (
          m.direction === "in" &&
          (!prevIds || !prevIds.has(m.id)) &&
          !storeIsHistorySyncedMessageId?.(m.id)
        ) {
          addedIn.push(m);
        }
      }
      nextIdsMap.set(k, nextIds);
      if (addedIn.length > 0) {
        newlyAddedInboundByConv.set(k, addedIn);
      }
    }
    prevMsgIdsByConvRef.current = nextIdsMap;

    const switchedConv = curKey !== prevActiveKeyRef.current;
    prevActiveKeyRef.current = curKey;

    // 3. 切入新会话：先捕获未读定位快照，再将侧栏水位标为已读
    if (switchedConv) {
      setIsActiveChatFollowingLatest(true);
      if (!curKey || !convMessagesMap[curKey]) {
        activeVisitUnreadIdsRef.current.clear();
        setActiveUnreadAnchor(null);
      } else {
        const curList = convMessagesMap[curKey];
        const wm = effectiveWatermarks[curKey] ?? ZERO_READ_WATERMARK;
        const extraSet = new Set<number>();
        for (const m of newlyAddedInboundByConv.get(curKey) ?? []) {
          if (!isMessageAfterWatermark(m, wm)) extraSet.add(m.id);
        }
        const info = computeUnreadForConversation(curList, wm, extraSet);
        if (info.unreadCount > 0 && info.firstUnreadMsgId !== null) {
          activeVisitUnreadIdsRef.current = new Set(info.unreadIds);
          setActiveUnreadAnchor({
            convKey: curKey,
            firstUnreadMsgId: info.firstUnreadMsgId,
            unreadCount: info.unreadCount,
          });
        } else {
          activeVisitUnreadIdsRef.current.clear();
          setActiveUnreadAnchor(null);
        }
        markRead(curKey, curList);
      }
    } else if (curKey && convMessagesMap[curKey]) {
      // 4. 留在当前会话期间收到离线队列突发消息（createdAt 距今 > 15s）：建立/扩展未读锚点，不静默吞掉
      const curList = convMessagesMap[curKey];
      const addedInCur = newlyAddedInboundByConv.get(curKey) ?? [];
      if (addedInCur.length > 0) {
        const now = Date.now();
        const queuedBurst = addedInCur.filter((m) => now - m.createdAt > OFFLINE_BURST_AGE_MS);
        if (queuedBurst.length > 0) {
          for (const m of queuedBurst) {
            activeVisitUnreadIdsRef.current.add(m.id);
          }
          const presentIds = new Set<number>();
          let firstUnreadMsgId: number | null = null;
          for (const m of curList) {
            if (activeVisitUnreadIdsRef.current.has(m.id)) {
              presentIds.add(m.id);
              if (firstUnreadMsgId === null) firstUnreadMsgId = m.id;
            }
          }
          activeVisitUnreadIdsRef.current = presentIds;
          if (firstUnreadMsgId !== null && presentIds.size > 0) {
            setActiveUnreadAnchor({
              convKey: curKey,
              firstUnreadMsgId,
              unreadCount: presentIds.size,
            });
          }
        }
      }
      // 仅当用户贴底跟看最新消息时推进当前会话的已读水位；向上翻阅历史期间暂缓推进，以便锁屏重开保留底部未看新消息
      if (isActiveChatFollowingLatest) {
        const latestWm = watermarkForMessages(curList);
        const existingWm = effectiveWatermarks[curKey];
        if (!watermarksEqual(existingWm, maxWatermark(existingWm, latestWm))) {
          markRead(curKey, curList);
        }
      }
    }

    // 5. 非当前会话收到早于既有水位的离线回填入站消息时，加密持久化至已读水位回填集合
    for (const [k, addedIn] of newlyAddedInboundByConv.entries()) {
      if (k === curKey) continue;
      const wm = effectiveWatermarks[k] ?? ZERO_READ_WATERMARK;
      const olderIds = addedIn.filter((m) => !isMessageAfterWatermark(m, wm)).map((m) => m.id);
      if (olderIds.length > 0) {
        recordBackfilled(k, olderIds);
      }
    }
  }, [
    unlocked,
    ready,
    watermarksReady,
    view,
    convMessagesMap,
    effectiveWatermarks,
    hasStoreWatermarks,
    isActiveChatFollowingLatest,
    markRead,
    recordBackfilled,
    storeIsHistorySyncedMessageId,
  ]);

  const unreadCounts = useMemo(() => {
    const curKey = activeConvKey(view);
    const out: Record<string, number> = {};
    if (!unlocked || !watermarksReady) return out;
    for (const [k, list] of Object.entries(convMessagesMap)) {
      if (k === curKey) {
        out[k] = 0;
      } else {
        out[k] = computeUnreadForConversation(list, effectiveWatermarks[k]).unreadCount;
      }
    }
    return out;
  }, [unlocked, watermarksReady, convMessagesMap, effectiveWatermarks, view]);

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
      // 有模态框、历史同步或图片灯箱处于活动状态时，避免后台快捷键穿透或叠加第二个弹窗
      if (panel || serverSubOpen || historySyncOpen || document.querySelector("dialog[open], .lightbox-backdrop")) {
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
  }, [ready, hasIdentity, unlocked, view, setView, lock, panel, serverSubOpen, historySyncOpen]);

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
      <ModalSuspendProvider suspended={historySyncOpen}>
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
              activeUnreadAnchor={activeUnreadAnchor}
              onFollowLatestChange={setIsActiveChatFollowingLatest}
              historySyncOpen={historySyncOpen}
            />
          </main>
          {panel === "add" && (
            <AddContactModal
              suspended={serverSubOpen || historySyncOpen}
              onClose={close}
              onOpenServerSettings={openServerFromChild}
              onAdded={(contact) => { close(); setView({ type: "chat", contactId: contact.id }); }}
            />
          )}
          {panel === "create" && (
            <CreateRoomModal
              suspended={serverSubOpen || historySyncOpen}
              onClose={close}
              onOpenServerSettings={openServerFromChild}
              onJoin={(invite) => { setServerSubOpen(false); setPanel({ join: invite }); }}
            />
          )}
          {(panel === "server" || serverSubOpen) && (
            <ServerModal suspended={historySyncOpen} onClose={serverSubOpen ? closeServerFromChild : close} />
          )}
          {panel && typeof panel === "object" && (
            <JoinRoomModal suspended={historySyncOpen} initial={panel.join} onClose={close} />
          )}
          <HistorySyncModal />
        </div>
      </ModalSuspendProvider>
    );
  }

  return (
    <ToastQueueProvider>
      {content}
      <Toasts />
    </ToastQueueProvider>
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
