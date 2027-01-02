// 聊天视图：私聊（联系人）与群聊统一组件
// 头部、消息分组流、写信栏（按在线/离线语境自适应）、宽屏非模态检查器、移动端边缘右滑返回
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useStore, type ReceiveReport } from "../lib/store";
import { formatDate, type Contact, type Group, type Message } from "../lib/types";
import { compareMessagesChronologically, type UnreadAnchor } from "../lib/messageOrdering";
import { actionTarget, encodeMessageAction, isActionEnvelope, isUndecryptedMessage, messagePreview, type Reaction } from "../lib/messageActions";
import { Avatar, BackButton, ConfirmDialog, ChatToastDock, ContextMenu, DiscardPartialDialog, Icon, PigeonIcon, Spinner, preferredScrollBehavior, roomStatusLabel, transportLabel } from "./common";
import { InviteButton } from "./RoomWaitingView";
import { parseContactBundle } from "../lib/km";
import { ATTACHMENT_MESSAGE_PREFIX, formatFileSize, parseAttachmentMessage } from "../lib/fileTransfer";
import { maybeCompressImageFile } from "../lib/imageCompress";
import MessageBubble, { type MessageGroupPosition } from "./MessageBubble";
import { parsePartialProgress } from "../lib/transferCenter";
import { pasteText } from "../lib/platform";
import ContactDetail from "./ContactDetail";
import GroupDetail from "./GroupDetail";
import ChatSearchPanel from "./ChatSearchPanel";
import {
  clearPendingSearchJump,
  consumePendingSearchJump,
  normalizeIdentityFpr,
  peekPendingSearchJump,
  setPendingSearchJump,
  type ChatSearchResult,
  type ChatSearchScope,
} from "./chatLocalSearch";
import {
  MAX_MOUNTED_MESSAGES,
  MESSAGE_PAGE_SIZE,
  SEARCH_JUMP_CONTEXT_COUNT,
  UNREAD_JUMP_CONTEXT_COUNT,
  useChatMessageWindow,
} from "./useChatMessageWindow";
import "./chatViewExtras.css";

const GROUP_WINDOW_MS = 3 * 60 * 1000;
const TOP_AUTO_LOAD_THRESHOLD = 48;
const BOTTOM_AUTO_LOAD_THRESHOLD = 48;

function computeGroupPositions(items: Message[], firstUnreadMsgId?: number | null): MessageGroupPosition[] {
  const canCluster = (a: Message, b: Message) => {
    if (firstUnreadMsgId != null && b.id === firstUnreadMsgId) return false;
    if (a.direction !== b.direction) return false;
    if ((a.senderFpr ?? "") !== (b.senderFpr ?? "")) return false;
    if (Math.abs(b.createdAt - a.createdAt) > GROUP_WINDOW_MS) return false;
    if (parseAttachmentMessage(a.body) || parseAttachmentMessage(b.body)) return false;
    if (a.status === "failed" || a.status === "partial" || b.status === "failed" || b.status === "partial") return false;
    return true;
  };
  return items.map((item, i) => {
    const prevSame = i > 0 && canCluster(items[i - 1], item);
    const nextSame = i < items.length - 1 && canCluster(item, items[i + 1]);
    if (!prevSame && !nextSame) return "single";
    if (!prevSame && nextSame) return "first";
    if (prevSame && nextSame) return "middle";
    return "last";
  });
}

function getElementTopInScrollContainer(scrollEl: HTMLElement, targetEl: HTMLElement): number | null {
  const scrollRect = scrollEl.getBoundingClientRect();
  const targetRect = targetEl.getBoundingClientRect();
  if (scrollRect.height > 0 || targetRect.height > 0 || targetRect.top !== 0 || scrollRect.top !== 0) {
    return targetRect.top - scrollRect.top + scrollEl.scrollTop;
  }
  if (scrollEl.scrollHeight <= scrollEl.clientHeight + 2 && scrollEl.scrollTop <= 0) {
    return null;
  }
  let top = 0;
  let node: HTMLElement | null = targetEl;
  while (node && node !== scrollEl) {
    top += node.offsetTop;
    node = node.offsetParent as HTMLElement | null;
  }
  if (node === scrollEl || targetEl.offsetTop > 0) {
    return top;
  }
  return null;
}

function isElementAboveScrollViewport(scrollEl: HTMLElement, targetEl: HTMLElement): boolean {
  const elTop = getElementTopInScrollContainer(scrollEl, targetEl);
  if (elTop === null) return false;
  return elTop < scrollEl.scrollTop;
}

function captureFirstVisibleMessageAnchor(scrollEl: HTMLElement): { msgId: number; top: number } | null {
  const nodes = scrollEl.querySelectorAll<HTMLElement>("[data-msg-id]");
  let fallback: { msgId: number; top: number } | null = null;
  for (const node of nodes) {
    const rawId = Number(node.dataset.msgId);
    if (!Number.isSafeInteger(rawId)) continue;
    const top = getElementTopInScrollContainer(scrollEl, node);
    if (top === null) continue;
    if (top >= scrollEl.scrollTop - 4) {
      return { msgId: rawId, top };
    }
    fallback = { msgId: rawId, top };
  }
  return fallback;
}

function scrollToElement(
  scrollEl: HTMLElement,
  targetEl: HTMLElement,
  behavior: ScrollBehavior,
  prevScrollStateRef: React.MutableRefObject<{
    scrollTop: number;
    anchor: { msgId: number; top: number } | null;
  }>,
) {
  const elTop = getElementTopInScrollContainer(scrollEl, targetEl);
  if (elTop !== null) {
    const targetScrollTop = Math.max(0, elTop - 12);
    if (typeof scrollEl.scrollTo === "function") {
      try {
        scrollEl.scrollTo({ top: targetScrollTop, behavior });
      } catch {
        scrollEl.scrollTop = targetScrollTop;
      }
    } else {
      scrollEl.scrollTop = targetScrollTop;
    }
    prevScrollStateRef.current.scrollTop = targetScrollTop;
    prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scrollEl);
  } else if (typeof targetEl.scrollIntoView === "function") {
    targetEl.scrollIntoView({ behavior, block: "start" });
  }
}

function PartialBanner({ contactId, groupId }: { contactId: number | null; groupId: string | null }) {
  const { partials } = useStore();
  const [discardId, setDiscardId] = useState<string | null>(null);
  const mine = partials.filter((p) => p.contextContactId === (groupId ? null : contactId));
  if (mine.length === 0) return null;
  return (
    <div className="partials">
      {mine.map((p) => {
        const progress = parsePartialProgress(p);
        return (
          <div key={p.msgId} className="notice flex items-center gap-2">
            <Icon name="inbox" size={15} />
            <span className="tabular-nums">
              {progress.corruptReceivedJson
                ? "无法核对已收分片，请重新粘贴完整密文"
                : `已收到 ${progress.receivedCount}/${progress.total} 块，可分次粘贴剩余密文`}（{p.msgId}）
            </span>
            <button
              type="button"
              className="quiet-action ml-auto shrink-0 text-danger"
              onClick={() => setDiscardId(p.msgId)}
              title="放弃这条未完成的消息"
            >
              放弃
            </button>
          </div>
        );
      })}
      {discardId && mine.some((p) => p.msgId === discardId) && (
        <DiscardPartialDialog msgId={discardId} onClose={() => setDiscardId(null)} />
      )}
    </div>
  );
}

interface ChatViewProps {
  contact?: Contact;
  group?: Group;
  preferredEndpointId?: string;
  input: string;
  setInput: React.Dispatch<React.SetStateAction<string>>;
  sidebarCollapsed?: boolean;
  onExpandSidebar?: () => void;
  unreadAnchor?: UnreadAnchor | null;
  onFollowLatestChange?: (following: boolean, convKey?: string | null) => void;
  historySyncOpen?: boolean;
}

export default function ChatView({
  contact,
  group,
  preferredEndpointId,
  input,
  setInput,
  sidebarCollapsed = false,
  onExpandSidebar,
  unreadAnchor = null,
  onFollowLatestChange,
  historySyncOpen = false,
}: ChatViewProps) {
  const {
    messages,
    partials,
    contacts,
    groups = [],
    sendMessage,
    sendGroupMessage,
    hideLocalMessage,
    replaceUndeliveredMessage,
    hiddenPrefsCorrupted = false,
    retryLoadConversationPreferences,
    resetCorruptedPreferences,
    sendFile,
    fileTransfers,
    cancelFileTransfer,
    importOfflineEncryptedFile,
    receivePaste,
    unlocked,
    relayStatus,
    toast,
    identity,
    pqFpr,
    onlineFprs,
    roomRuntimes,
    endpointForGroup,
    endpointForContact,
    endpointsForContact,
    reconnectRoomEndpoint,
    contactSecurity,
    settings,
    setView,
  } = useStore();

  const list = contact ? messages[String(contact.id)] ?? [] : group ? messages[group.id] ?? [] : [];
  const convKey = contact ? `chat:${contact.id}` : group ? `group:${group.id}` : null;
  const identityFpr = normalizeIdentityFpr(identity?.fingerprint);
  const initialSearchJumpMsgId = unlocked ? peekPendingSearchJump(convKey, identityFpr) : null;
  const followLatest = useRef(initialSearchJumpMsgId === null);
  const [isFollowingLatest, setIsFollowingLatest] = useState(initialSearchJumpMsgId === null);
  // 初始 following 置 null，确保按会话键首次同步跟底状态（尤其是搜索跳转的 false）不会被去重吞掉
  const lastReportedFollowRef = useRef<{ convKey: string | null; following: boolean | null }>({
    convKey,
    following: null,
  });

  const {
    visibleMessages,
    windowStartIndex,
    windowEndIndex,
    hiddenOlderCount,
    hiddenNewerCount,
    hasOlderMessages,
    hasNewerMessages,
    loadOlder,
    loadNewer,
    jumpToLatest: jumpToLatestWindow,
    revealMessage,
  } = useChatMessageWindow(convKey, list, {
    pageSize: MESSAGE_PAGE_SIZE,
    maxMounted: MAX_MOUNTED_MESSAGES,
    followLatest: isFollowingLatest,
    initialRevealMsgId: initialSearchJumpMsgId,
    initialRevealContextBefore: SEARCH_JUMP_CONTEXT_COUNT,
  });
  const hasNewerMessagesRef = useRef(hasNewerMessages);
  hasNewerMessagesRef.current = hasNewerMessages;
  const pendingOutgoingTransfers = useMemo(() => {
    const candidates = Object.values(fileTransfers ?? {}).filter((t) => {
      if (t.direction !== "out" || t.status !== "sending") return false;
      return group ? t.groupId === group.id : contact ? t.contactId === contact.id : false;
    });
    if (candidates.length === 0) return [];
    const renderedKeys = new Set<string>();
    const unmatched = new Set(candidates);
    // 仅对严格匹配附件前缀的消息做解析，自尾向前全部命中后立即停止
    for (let i = list.length - 1; i >= 0 && unmatched.size > 0; i--) {
      const m = list[i];
      if (m.direction !== "out" || !m.body.startsWith(ATTACHMENT_MESSAGE_PREFIX)) continue;
      const att = parseAttachmentMessage(m.body);
      if (!att) continue;
      if (att.storageId) renderedKeys.add(att.storageId);
      if (att.fileId) renderedKeys.add(att.fileId);
      for (const t of unmatched) {
        const sid = t.storageId ?? t.fileId;
        if (renderedKeys.has(sid) || renderedKeys.has(t.fileId)) {
          unmatched.delete(t);
        }
      }
    }
    return Array.from(unmatched);
  }, [contact, fileTransfers, group, list]);
  const listRef = useRef(list);
  listRef.current = list;
  const title = contact ? contact.name : group?.name ?? "";
  const [sending, setSending] = useState(false);
  const [pasting, setPasting] = useState(false);
  const [importingFile, setImportingFile] = useState(false);
  const [dragging, setDragging] = useState(false);
  // I-3: 绑定当前会话身份与目标对象，在锁屏、切换身份、切换会话或组件卸载时立即永久作废正在进行的导入与发图压缩批次
  const sendBatchSeqRef = useRef(0);
  const unmountedRef = useRef(false);
  const liveSessionRef = useRef({
    unlocked,
    identityFpr: (identity?.fingerprint ?? "").replace(/[\s:-]+/g, "").toLowerCase(),
    contactId: contact?.id ?? null,
    contactFpr: (contact?.fingerprint ?? "").replace(/[\s:-]+/g, "").toLowerCase(),
    groupId: group?.id ?? null,
  });
  liveSessionRef.current = {
    unlocked,
    identityFpr: (identity?.fingerprint ?? "").replace(/[\s:-]+/g, "").toLowerCase(),
    contactId: contact?.id ?? null,
    contactFpr: (contact?.fingerprint ?? "").replace(/[\s:-]+/g, "").toLowerCase(),
    groupId: group?.id ?? null,
  };
  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      sendBatchSeqRef.current += 1;
    };
  }, []);
  useEffect(() => {
    sendBatchSeqRef.current += 1;
    return () => {
      sendBatchSeqRef.current += 1;
    };
  }, [unlocked, identity?.fingerprint, contact?.id, contact?.fingerprint, group?.id]);
  const [showDetail, setShowDetail] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchScope, setSearchScope] = useState<ChatSearchScope>("current");
  const [searchQuery, setSearchQuery] = useState("");
  const [searchDateFrom, setSearchDateFrom] = useState("");
  const [searchDateTo, setSearchDateTo] = useState("");
  const [activeSearchResultKey, setActiveSearchResultKey] = useState<string | null>(null);
  const [highlightedMsgId, setHighlightedMsgId] = useState<number | null>(initialSearchJumpMsgId);
  const [cipherMenuPos, setCipherMenuPos] = useState<{ x: number; y: number } | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const streamRef = useRef<HTMLDivElement>(null);
  const firstUnreadElRef = useRef<HTMLDivElement>(null);
  const pageHeadingRef = useRef<HTMLElement>(null);
  const searchBtnRef = useRef<HTMLButtonElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const offlineInputRef = useRef<HTMLInputElement>(null);
  const cipherBtnRef = useRef<HTMLButtonElement>(null);
  const dragDepthRef = useRef(0);
  const swipeStartRef = useRef<{ x: number; y: number } | null>(null);
  const [belowViewportNewCount, setBelowViewportNewCount] = useState(0);
  const [unreadJumpDismissed, setUnreadJumpDismissed] = useState(false);
  const [isFirstUnreadAboveViewport, setIsFirstUnreadAboveViewport] = useState(false);
  const hasEvaluatedAboveViewportRef = useRef(false);
  const prevAnchorFirstIdRef = useRef<number | null>(null);
  const pendingOlderLoadRef = useRef(false);
  const pendingNewerLoadRef = useRef(false);
  const pendingScrollToLatestRef = useRef(false);
  const topAutoLoadArmedRef = useRef(true);
  const bottomAutoLoadArmedRef = useRef(true);
  const pendingJumpRef = useRef<{ msgId: number; behavior: ScrollBehavior; kind: "unread" | "search" } | null>(
    initialSearchJumpMsgId !== null
      ? { msgId: initialSearchJumpMsgId, behavior: "auto", kind: "search" }
      : null,
  );
  const countedTailIdsRef = useRef<Set<number>>(new Set());
  const prevConvKeyRef = useRef(convKey);
  const prevIdentityFprRef = useRef(identityFpr);
  const prevScrollStateRef = useRef<{
    ids: Set<number>;
    firstId: number | null;
    lastId: number | null;
    lastCreatedAt: number;
    bottomBaseline: { createdAt: number; id: number } | null;
    scrollHeight: number;
    scrollTop: number;
    anchor: { msgId: number; top: number } | null;
    initialized: boolean;
  }>({
    ids: new Set(),
    firstId: null,
    lastId: null,
    lastCreatedAt: 0,
    bottomBaseline: null,
    scrollHeight: 0,
    scrollTop: 0,
    anchor: null,
    initialized: false,
  });

  const reportFollowLatest = useCallback(
    (following: boolean) => {
      followLatest.current = following;
      setIsFollowingLatest((prev) => (prev === following ? prev : following));
      if (
        lastReportedFollowRef.current.convKey !== convKey ||
        lastReportedFollowRef.current.following !== following
      ) {
        lastReportedFollowRef.current = { convKey, following };
        onFollowLatestChange?.(following, convKey);
      }
    },
    [convKey, onFollowLatestChange],
  );

  // 锁屏或切换身份时立即清空本机内存搜索状态与跨会话跳转槽，杜绝跨身份明文残留
  useLayoutEffect(() => {
    const switchedIdentity = prevIdentityFprRef.current !== identityFpr;
    prevIdentityFprRef.current = identityFpr;
    if (!unlocked || switchedIdentity) {
      clearPendingSearchJump();
      setSearchOpen(false);
      setSearchScope("current");
      setSearchQuery("");
      setSearchDateFrom("");
      setSearchDateTo("");
      setActiveSearchResultKey(null);
      setHighlightedMsgId(null);
      if (pendingJumpRef.current?.kind === "search") {
        pendingJumpRef.current = null;
      }
    }
  }, [unlocked, identityFpr]);

  // ⌘F / Ctrl+F 在当前聊天内打开本机搜索（有弹窗或灯箱时避免穿透）
  useEffect(() => {
    if (!unlocked) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (!(event.metaKey || event.ctrlKey) || event.shiftKey || event.altKey) return;
      if (event.key.toLowerCase() !== "f") return;
      if (document.querySelector("dialog[open], .lightbox-backdrop")) return;
      event.preventDefault();
      setSearchOpen(true);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [unlocked]);

  const { activeUnreadAnchor, firstUnreadIndex } = useMemo(() => {
    if (!unreadAnchor || unreadAnchor.unreadCount <= 0) {
      return { activeUnreadAnchor: null, firstUnreadIndex: -1 };
    }
    if (convKey && unreadAnchor.convKey !== convKey) {
      return { activeUnreadAnchor: null, firstUnreadIndex: -1 };
    }
    let idx = -1;
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i].id === unreadAnchor.firstUnreadMsgId) {
        idx = i;
        break;
      }
    }
    if (idx === -1) {
      return { activeUnreadAnchor: null, firstUnreadIndex: -1 };
    }
    return { activeUnreadAnchor: unreadAnchor, firstUnreadIndex: idx };
  }, [unreadAnchor, convKey, list]);

  const isFirstUnreadAboveWindow =
    activeUnreadAnchor !== null && firstUnreadIndex >= 0 && firstUnreadIndex < windowStartIndex;
  const isFirstUnreadOutsideWindow =
    activeUnreadAnchor !== null &&
    firstUnreadIndex >= 0 &&
    (firstUnreadIndex < windowStartIndex || firstUnreadIndex >= windowEndIndex);

  // 若调用方未通过 key 重挂载直接切换会话，重置滚动、高亮与未读定位状态
  useLayoutEffect(() => {
    if (prevConvKeyRef.current === convKey) return;
    prevConvKeyRef.current = convKey;
    const pendingMsgId = unlocked ? peekPendingSearchJump(convKey, identityFpr) : null;
    prevScrollStateRef.current = {
      ids: new Set(),
      firstId: null,
      lastId: null,
      lastCreatedAt: 0,
      bottomBaseline: null,
      scrollHeight: 0,
      scrollTop: 0,
      anchor: null,
      initialized: false,
    };
    countedTailIdsRef.current.clear();
    pendingOlderLoadRef.current = false;
    pendingNewerLoadRef.current = false;
    pendingScrollToLatestRef.current = false;
    pendingJumpRef.current =
      pendingMsgId !== null ? { msgId: pendingMsgId, behavior: "auto", kind: "search" } : null;
    topAutoLoadArmedRef.current = true;
    bottomAutoLoadArmedRef.current = true;
    hasEvaluatedAboveViewportRef.current = false;
    prevAnchorFirstIdRef.current = null;
    setBelowViewportNewCount(0);
    setUnreadJumpDismissed(false);
    setIsFirstUnreadAboveViewport(false);
    setHighlightedMsgId(pendingMsgId);
    setActiveSearchResultKey(null);
    lastReportedFollowRef.current = { convKey, following: null };
    reportFollowLatest(pendingMsgId === null);
  }, [convKey, identityFpr, unlocked, reportFollowLatest]);

  // ⌘I 切换详情检查器 / 侧栏右键「查看详情」显式展开检查器
  useEffect(() => {
    const onToggle = () => setShowDetail((v) => !v);
    const onOpen = () => setShowDetail(true);
    window.addEventListener("pigeon:toggle-inspector", onToggle);
    window.addEventListener("pigeon:open-inspector", onOpen);
    return () => {
      window.removeEventListener("pigeon:toggle-inspector", onToggle);
      window.removeEventListener("pigeon:open-inspector", onOpen);
    };
  }, []);

  const dmEndpoints = contact ? endpointsForContact(contact.id) : [];
  const endpoint = contact ? endpointForContact(contact.id, preferredEndpointId) : group && endpointForGroup(group.id);
  const runtime = endpoint && roomRuntimes[endpoint.id];
  const roomOnline = runtime?.status === "online";
  const transport = runtime?.transport ?? endpoint?.transport;
  const archived = group?.id.startsWith("sr_") && !endpoint;
  // 独立群只走绑定的节点。私聊节点掉线后，Store 会选私人中继或本地密文。
  const relayActive = relayStatus === "online" && (group ? !endpoint && !archived : !!contact?.fingerprint);
  const onNetwork = roomOnline || relayActive;
  const peerOnline = contact?.fingerprint && (roomOnline ? runtime.onlineFprs : onlineFprs).includes(contact.fingerprint);
  const groupOnlineCount = useMemo(() => {
    if (!group) return 0;
    const myFpr = identity?.fingerprint ?? "";
    const live = roomOnline ? runtime.onlineFprs : onlineFprs;
    return new Set(
      group.members.filter((fpr) => fpr !== myFpr && live.includes(fpr)),
    ).size;
  }, [group, identity?.fingerprint, onlineFprs, roomOnline, runtime?.onlineFprs]);
  const security = useMemo(() => contact && contactSecurity(contact.id), [contact, contacts, contactSecurity, identity]);
  const groupPq = useMemo(() => {
    if (!group) return false;
    const peers = group.members.filter((fpr) => fpr !== identity?.fingerprint);
    return peers.length > 0 && peers.every((fpr) => {
      const peer = contacts.find((candidate) => candidate.fingerprint === fpr);
      return peer && parseContactBundle(peer);
    });
  }, [group, contacts, identity]);
  const pq = !!pqFpr && (group ? groupPq : !!security?.pqFpr);
  const waitingForPeer = !!group && !group.members.some((fpr) => fpr !== identity?.fingerprint);
  const canEncrypt = unlocked && !identity?.revokedAt && (group
    ? onNetwork && !archived && !waitingForPeer
    : !!contact?.publicKey && !security?.revoked);
  const channel = roomOnline ? transportLabel(runtime.transport)
    : relayActive ? "私人中继"
    : group && endpoint ? transportLabel(runtime?.transport ?? endpoint.transport) + " · " + roomStatusLabel[runtime?.status ?? "disconnected"]
    : group && !archived ? "私人中继 · " + roomStatusLabel[relayStatus]
    : "离线密文模式";
  const [compose, setCompose] = useState<{ type: "edit" | "reply" | "replace"; id: number } | null>(null);
  const [editText, setEditText] = useState("");
  const [removal, setRemoval] = useState<{ type: "recall" | "hide"; id: number } | null>(null);
  const [confirmResetHidden, setConfirmResetHidden] = useState(false);
  const [recoveringHidden, setRecoveringHidden] = useState(false);
  const textarea = useRef<HTMLTextAreaElement>(null);
  const source = compose && list.find(m => m.id === compose.id && !m.actions?.recalled);
  const removing = removal && list.find(m => m.id === removal.id);
  const composingText = compose?.type === "edit" || compose?.type === "replace" ? editText : input;
  const sendAction =
    compose?.type === "replace"
      ? source?.channel === "offline" || source?.status === "local" || (!onNetwork && !group)
        ? "重新生成密文"
        : "修改并重发"
      : compose?.type === "edit"
        ? onNetwork || group
          ? "保存编辑"
          : "重新生成密文"
        : onNetwork || group
          ? "发送"
          : "生成密文";
  function cancelCompose() {
    setCompose(null);
    setEditText("");
  }
  useEffect(() => {
    if (compose && !source) cancelCompose();
  }, [compose, source]);
  useEffect(() => {
    if (!compose) return;
    textarea.current?.focus();
    const esc = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.isComposing || e.defaultPrevented ||
          document.querySelector("dialog[open], .context-menu, .lightbox-backdrop")) return;
      e.preventDefault();
      cancelCompose();
    };
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [compose]);
  const visiblePartials = partials.filter((p) => p.contextContactId === (contact?.id ?? null));

  const scrollToLatest = useCallback(() => {
    const curLast = listRef.current[listRef.current.length - 1] ?? null;
    const tail = curLast ? { createdAt: curLast.createdAt, id: curLast.id } : null;
    prevScrollStateRef.current.bottomBaseline = tail;
    countedTailIdsRef.current.clear();
    setHighlightedMsgId(null);
    setBelowViewportNewCount(0);
    reportFollowLatest(true);
    topAutoLoadArmedRef.current = true;
    bottomAutoLoadArmedRef.current = true;
    pendingJumpRef.current = null;

    if (hasNewerMessagesRef.current) {
      pendingScrollToLatestRef.current = true;
      jumpToLatestWindow();
      return;
    }

    const scroll = scrollRef.current;
    if (scroll) {
      scroll.scrollTop = Math.max(0, scroll.scrollHeight - scroll.clientHeight);
      prevScrollStateRef.current.scrollHeight = scroll.scrollHeight;
      prevScrollStateRef.current.scrollTop = scroll.scrollTop;
      prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scroll);
    }
  }, [jumpToLatestWindow, reportFollowLatest]);

  const loadOlderMessages = useCallback(() => {
    if (!hasOlderMessages) return;
    const scrollEl = scrollRef.current;
    if (scrollEl) {
      prevScrollStateRef.current.scrollHeight = scrollEl.scrollHeight;
      prevScrollStateRef.current.scrollTop = scrollEl.scrollTop;
      prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scrollEl);
    }
    reportFollowLatest(false);
    pendingOlderLoadRef.current = true;
    topAutoLoadArmedRef.current = false;
    if (!loadOlder()) {
      pendingOlderLoadRef.current = false;
    }
  }, [hasOlderMessages, loadOlder, reportFollowLatest]);

  const loadNewerMessages = useCallback(() => {
    if (!hasNewerMessages) return;
    const scrollEl = scrollRef.current;
    if (scrollEl) {
      prevScrollStateRef.current.scrollHeight = scrollEl.scrollHeight;
      prevScrollStateRef.current.scrollTop = scrollEl.scrollTop;
      prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scrollEl);
    }
    reportFollowLatest(false);
    pendingNewerLoadRef.current = true;
    bottomAutoLoadArmedRef.current = false;
    if (!loadNewer()) {
      pendingNewerLoadRef.current = false;
    }
  }, [hasNewerMessages, loadNewer, reportFollowLatest]);

  // 软键盘弹出 / VisualViewport 缩放时保持跟底滚动
  useEffect(() => {
    const onViewportResize = () => {
      if (!followLatest.current || hasNewerMessagesRef.current) return;
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => {
          if (followLatest.current && !hasNewerMessagesRef.current) scrollToLatest();
        });
      } else {
        scrollToLatest();
      }
    };
    window.addEventListener("pigeon:viewport-resize", onViewportResize);
    return () => window.removeEventListener("pigeon:viewport-resize", onViewportResize);
  }, [scrollToLatest]);

  // 图片加载与动态高度变化稳定性：跟底时贴底，翻阅历史/跳转后按锚点冻结视口不跳动（兼容无 overflow-anchor 的 WebView）
  useEffect(() => {
    const scrollEl = scrollRef.current;
    const streamEl = streamRef.current;
    if (!scrollEl || !streamEl) return;

    const stabilizeScroll = () => {
      if (scrollEl.clientHeight <= 0) return;
      if (pendingJumpRef.current !== null || pendingScrollToLatestRef.current) return;
      if (followLatest.current && !hasNewerMessagesRef.current) {
        const nextTop = Math.max(0, scrollEl.scrollHeight - scrollEl.clientHeight);
        if (Math.abs(scrollEl.scrollTop - nextTop) > 0.5) {
          scrollEl.scrollTop = nextTop;
        }
        prevScrollStateRef.current.scrollHeight = scrollEl.scrollHeight;
        prevScrollStateRef.current.scrollTop = nextTop;
        prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scrollEl);
        return;
      }
      const prev = prevScrollStateRef.current;
      if (!prev.initialized) return;
      const prevAnchor = prev.anchor;
      if (prevAnchor !== null) {
        const anchorEl = scrollEl.querySelector<HTMLElement>(`[data-msg-id="${prevAnchor.msgId}"]`);
        if (anchorEl) {
          const nextTop = getElementTopInScrollContainer(scrollEl, anchorEl);
          if (nextTop !== null) {
            const anchorDelta = nextTop - prevAnchor.top;
            if (anchorDelta !== 0) {
              scrollEl.scrollTop = Math.max(0, prev.scrollTop + anchorDelta);
            }
            prev.scrollHeight = scrollEl.scrollHeight;
            prev.scrollTop = scrollEl.scrollTop;
            prev.anchor = captureFirstVisibleMessageAnchor(scrollEl);
            return;
          }
        }
      }
      prev.scrollHeight = scrollEl.scrollHeight;
      prev.scrollTop = scrollEl.scrollTop;
    };

    const onCaptureLoad = (e: Event) => {
      const target = e.target as HTMLElement | null;
      if (target && target.tagName === "IMG") {
        stabilizeScroll();
      }
    };
    scrollEl.addEventListener("load", onCaptureLoad, true);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(stabilizeScroll);
      observer.observe(streamEl);
      observer.observe(scrollEl);
    }
    return () => {
      scrollEl.removeEventListener("load", onCaptureLoad, true);
      observer?.disconnect();
    };
  }, []);

  const evaluateFirstUnreadVisibility = useCallback(() => {
    if (!activeUnreadAnchor) {
      setIsFirstUnreadAboveViewport(false);
      return;
    }
    if (isFirstUnreadAboveWindow) {
      setIsFirstUnreadAboveViewport(true);
      hasEvaluatedAboveViewportRef.current = true;
      return;
    }
    if (isFirstUnreadOutsideWindow) {
      setIsFirstUnreadAboveViewport(false);
      return;
    }
    const scrollEl = scrollRef.current;
    const targetEl = firstUnreadElRef.current;
    if (!scrollEl || !targetEl) {
      setIsFirstUnreadAboveViewport(false);
      return;
    }
    const above = isElementAboveScrollViewport(scrollEl, targetEl);
    setIsFirstUnreadAboveViewport(above);
    if (above) {
      hasEvaluatedAboveViewportRef.current = true;
    }
  }, [activeUnreadAnchor, isFirstUnreadAboveWindow, isFirstUnreadOutsideWindow]);

  const jumpToFirstUnread = useCallback(() => {
    const scrollEl = scrollRef.current;
    const targetEl = firstUnreadElRef.current;
    reportFollowLatest(false);
    setUnreadJumpDismissed(true);
    setIsFirstUnreadAboveViewport(false);
    setHighlightedMsgId(null);
    topAutoLoadArmedRef.current = false;
    bottomAutoLoadArmedRef.current = false;
    const scrollBehavior = preferredScrollBehavior();
    if (isFirstUnreadOutsideWindow && activeUnreadAnchor) {
      pendingJumpRef.current = {
        msgId: activeUnreadAnchor.firstUnreadMsgId,
        behavior: scrollBehavior,
        kind: "unread",
      };
      revealMessage(activeUnreadAnchor.firstUnreadMsgId, UNREAD_JUMP_CONTEXT_COUNT);
      return;
    }
    if (!scrollEl || !targetEl) return;
    scrollToElement(scrollEl, targetEl, scrollBehavior, prevScrollStateRef);
  }, [activeUnreadAnchor, isFirstUnreadOutsideWindow, reportFollowLatest, revealMessage]);

  const jumpToMessageInCurrent = useCallback(
    (msgId: number) => {
      reportFollowLatest(false);
      setHighlightedMsgId(msgId);
      topAutoLoadArmedRef.current = false;
      bottomAutoLoadArmedRef.current = false;
      const scrollBehavior = preferredScrollBehavior();
      const scrollEl = scrollRef.current;
      const targetEl = scrollEl?.querySelector<HTMLElement>(`[data-msg-id="${msgId}"]`) ?? null;
      if (scrollEl && targetEl) {
        scrollToElement(scrollEl, targetEl, scrollBehavior, prevScrollStateRef);
        topAutoLoadArmedRef.current = scrollEl.scrollTop > TOP_AUTO_LOAD_THRESHOLD;
        bottomAutoLoadArmedRef.current =
          scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight > BOTTOM_AUTO_LOAD_THRESHOLD;
        return;
      }
      pendingJumpRef.current = {
        msgId,
        behavior: scrollBehavior,
        kind: "search",
      };
      revealMessage(msgId, SEARCH_JUMP_CONTEXT_COUNT);
    },
    [reportFollowLatest, revealMessage],
  );

  const handleSelectSearchResult = useCallback(
    (result: ChatSearchResult) => {
      if (!unlocked) return;
      setActiveSearchResultKey(result.key);
      if (result.convKey === convKey) {
        jumpToMessageInCurrent(result.messageId);
        return;
      }
      setPendingSearchJump({
        identityFpr,
        convKey: result.convKey,
        msgId: result.messageId,
      });
      setSearchOpen(false);
      setView(result.view);
    },
    [unlocked, convKey, identityFpr, jumpToMessageInCurrent, setView],
  );

  const closeSearchPanel = useCallback(() => {
    setSearchOpen(false);
    searchBtnRef.current?.focus();
  }, []);

  // 当未读定位锚点首次出现或最早未读消息变更为更早消息时重置顶部跳转胶囊状态
  useLayoutEffect(() => {
    const nextFirstId = activeUnreadAnchor?.firstUnreadMsgId ?? null;
    if (nextFirstId !== prevAnchorFirstIdRef.current) {
      prevAnchorFirstIdRef.current = nextFirstId;
      setUnreadJumpDismissed(false);
      hasEvaluatedAboveViewportRef.current = false;
    }
    evaluateFirstUnreadVisibility();
    const raf = typeof requestAnimationFrame === "function" ? requestAnimationFrame(evaluateFirstUnreadVisibility) : 0;
    return () => {
      if (raf && typeof cancelAnimationFrame === "function") cancelAnimationFrame(raf);
    };
  }, [
    activeUnreadAnchor?.firstUnreadMsgId,
    activeUnreadAnchor?.unreadCount,
    isFirstUnreadAboveWindow,
    isFirstUnreadOutsideWindow,
    visibleMessages.length,
    evaluateFirstUnreadVisibility,
  ]);

  // 智能滚动管理：首次进入滚动到底部（或直达跨会话搜索目标）；双向扩页/回填保持锚点不跳动；尾部新消息按跟底/分离状态滚动或显示胶囊
  useLayoutEffect(() => {
    const scrollEl = scrollRef.current;
    const prev = prevScrollStateRef.current;
    const first = visibleMessages[0] ?? null;
    const last = visibleMessages[visibleMessages.length - 1] ?? null;
    const listTail = list.length > 0 ? list[list.length - 1] : null;
    const wasPendingOlderLoad = pendingOlderLoadRef.current;
    const wasPendingNewerLoad = pendingNewerLoadRef.current;
    pendingOlderLoadRef.current = false;
    pendingNewerLoadRef.current = false;

    const recordSnapshot = () => {
      prev.ids = new Set(visibleMessages.map((m) => m.id));
      prev.firstId = first?.id ?? null;
      prev.lastId = last?.id ?? null;
      prev.lastCreatedAt = last?.createdAt ?? 0;
      if (scrollEl) {
        prev.scrollHeight = scrollEl.scrollHeight;
        prev.scrollTop = scrollEl.scrollTop;
        prev.anchor = captureFirstVisibleMessageAnchor(scrollEl);
      }
    };

    if (!prev.initialized) {
      if (visibleMessages.length > 0) {
        const pendingInitJump = pendingJumpRef.current;
        if (pendingInitJump && pendingInitJump.kind === "search") {
          consumePendingSearchJump(convKey, identityFpr);
          const targetEl = scrollEl?.querySelector<HTMLElement>(`[data-msg-id="${pendingInitJump.msgId}"]`) ?? null;
          pendingJumpRef.current = null;
          if (scrollEl && targetEl) {
            reportFollowLatest(false);
            scrollToElement(scrollEl, targetEl, pendingInitJump.behavior, prevScrollStateRef);
            const tail = listTail ? { createdAt: listTail.createdAt, id: listTail.id } : null;
            prev.bottomBaseline = tail;
            countedTailIdsRef.current.clear();
            recordSnapshot();
            prev.initialized = true;
            topAutoLoadArmedRef.current = scrollEl.scrollTop > TOP_AUTO_LOAD_THRESHOLD;
            bottomAutoLoadArmedRef.current =
              scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight > BOTTOM_AUTO_LOAD_THRESHOLD;
            evaluateFirstUnreadVisibility();
            return;
          }
          setHighlightedMsgId(null);
        }
        scrollToLatest();
        recordSnapshot();
        const tail = listTail ? { createdAt: listTail.createdAt, id: listTail.id } : null;
        prev.bottomBaseline = tail;
        countedTailIdsRef.current.clear();
        prev.initialized = true;
        if (scrollEl) {
          topAutoLoadArmedRef.current =
            scrollEl.scrollHeight <= scrollEl.clientHeight + 2 || scrollEl.scrollTop > TOP_AUTO_LOAD_THRESHOLD;
          bottomAutoLoadArmedRef.current = true;
        }
        evaluateFirstUnreadVisibility();
      }
      return;
    }

    // 显式「回到最新」切回最新页后立即贴底
    if (pendingScrollToLatestRef.current && !hasNewerMessages) {
      pendingScrollToLatestRef.current = false;
      if (scrollEl) {
        scrollEl.scrollTop = Math.max(0, scrollEl.scrollHeight - scrollEl.clientHeight);
      }
      const tail = listTail ? { createdAt: listTail.createdAt, id: listTail.id } : null;
      prev.bottomBaseline = tail;
      countedTailIdsRef.current.clear();
      recordSnapshot();
      topAutoLoadArmedRef.current = (scrollEl?.scrollTop ?? 0) > TOP_AUTO_LOAD_THRESHOLD;
      bottomAutoLoadArmedRef.current = true;
      evaluateFirstUnreadVisibility();
      return;
    }

    // 从完整列表尾部逆扫至 bottomBaseline（O(基线后消息数)），同时兼顾分离窗口新消息提示与乱序后解码的实时新消息
    const newlyArrivedAtTail: Message[] = [];
    if (listTail !== null) {
      const baseline = prev.bottomBaseline;
      for (let i = list.length - 1; i >= 0; i--) {
        const m = list[i];
        if (baseline !== null && compareMessagesChronologically(m, baseline) <= 0) break;
        if (!countedTailIdsRef.current.has(m.id)) {
          countedTailIdsRef.current.add(m.id);
          newlyArrivedAtTail.push(m);
        }
      }
      newlyArrivedAtTail.reverse();
    } else {
      countedTailIdsRef.current.clear();
    }

    const visibleIdSet = new Set(visibleMessages.map((m) => m.id));
    const added: Message[] = [];
    for (const m of visibleMessages) {
      if (!prev.ids.has(m.id)) added.push(m);
    }
    const hadTopRemoval = prev.firstId !== null && !visibleIdSet.has(prev.firstId);
    const hadBottomRemoval = prev.lastId !== null && !visibleIdSet.has(prev.lastId);

    const appendedAtBottom: Message[] = [];
    const backfilledAbove: Message[] = [];
    if (added.length > 0) {
      const frontier = followLatest.current
        ? prev.lastId !== null
          ? { createdAt: prev.lastCreatedAt, id: prev.lastId }
          : null
        : prev.bottomBaseline;
      for (const m of added) {
        if (frontier === null || compareMessagesChronologically(m, frontier) > 0) {
          appendedAtBottom.push(m);
        } else {
          backfilledAbove.push(m);
        }
      }
    }

    // 未读或搜索跳转目标此前不在窗口内：扩页提交后直接滚至目标元素，不被上方锚点补偿覆盖
    const pendingJump = pendingJumpRef.current;
    if (pendingJump !== null && scrollEl) {
      const targetEl =
        pendingJump.kind === "unread"
          ? activeUnreadAnchor?.firstUnreadMsgId === pendingJump.msgId
            ? firstUnreadElRef.current
            : null
          : scrollEl.querySelector<HTMLElement>(`[data-msg-id="${pendingJump.msgId}"]`);
      if (targetEl) {
        pendingJumpRef.current = null;
        if (pendingJump.kind === "search") {
          consumePendingSearchJump(convKey, identityFpr);
        }
        if (newlyArrivedAtTail.length > 0) {
          const newInCount = newlyArrivedAtTail.filter((m) => m.direction === "in").length;
          if (newInCount > 0) {
            setBelowViewportNewCount((c) => c + newInCount);
          }
        }
        scrollToElement(scrollEl, targetEl, pendingJump.behavior, prevScrollStateRef);
        recordSnapshot();
        topAutoLoadArmedRef.current = scrollEl.scrollTop > TOP_AUTO_LOAD_THRESHOLD;
        bottomAutoLoadArmedRef.current =
          scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight > BOTTOM_AUTO_LOAD_THRESHOLD;
        evaluateFirstUnreadVisibility();
        return;
      }
      if (
        (pendingJump.kind === "unread" &&
          (activeUnreadAnchor?.firstUnreadMsgId !== pendingJump.msgId || !isFirstUnreadOutsideWindow)) ||
        (pendingJump.kind === "search" && !visibleIdSet.has(pendingJump.msgId) && !list.some((m) => m.id === pendingJump.msgId))
      ) {
        pendingJumpRef.current = null;
      }
    }

    const shouldCompensatePosition =
      !followLatest.current &&
      scrollEl &&
      (backfilledAbove.length > 0 || hadTopRemoval || wasPendingNewerLoad);

    if (shouldCompensatePosition) {
      let adjustedByAnchor = false;
      const prevAnchor = prev.anchor;
      if (prevAnchor !== null) {
        const anchorEl = scrollEl.querySelector<HTMLElement>(`[data-msg-id="${prevAnchor.msgId}"]`);
        if (anchorEl) {
          const nextTop = getElementTopInScrollContainer(scrollEl, anchorEl);
          if (nextTop !== null) {
            const anchorDelta = nextTop - prevAnchor.top;
            if (anchorDelta !== 0) {
              // 以插入/裁剪前的视口为基准，避免浏览器原生滚动锚定已生效时重复补偿。
              scrollEl.scrollTop = Math.max(0, prev.scrollTop + anchorDelta);
            }
            adjustedByAnchor = true;
          }
        }
      }
      if (
        !adjustedByAnchor &&
        appendedAtBottom.length === 0 &&
        !hadTopRemoval &&
        !hadBottomRemoval &&
        backfilledAbove.length > 0
      ) {
        const delta = scrollEl.scrollHeight - prev.scrollHeight;
        if (delta > 0) {
          scrollEl.scrollTop = prev.scrollTop + delta;
        }
      }
    }

    if (newlyArrivedAtTail.length > 0) {
      if (
        (followLatest.current && !hasNewerMessages) ||
        newlyArrivedAtTail.some((m) => m.direction === "out")
      ) {
        scrollToLatest();
      } else {
        const newInCount = newlyArrivedAtTail.filter((m) => m.direction === "in").length;
        if (newInCount > 0) {
          setBelowViewportNewCount((c) => c + newInCount);
        }
      }
    } else if (backfilledAbove.length > 0 && followLatest.current && !hasNewerMessages) {
      scrollToLatest();
    }

    if (followLatest.current && !hasNewerMessages) {
      prev.bottomBaseline = listTail ? { createdAt: listTail.createdAt, id: listTail.id } : null;
      countedTailIdsRef.current.clear();
    }
    recordSnapshot();
    if (scrollEl) {
      if (wasPendingOlderLoad) {
        topAutoLoadArmedRef.current = scrollEl.scrollTop > TOP_AUTO_LOAD_THRESHOLD;
      }
      if (wasPendingNewerLoad) {
        bottomAutoLoadArmedRef.current =
          scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight > BOTTOM_AUTO_LOAD_THRESHOLD;
      }
    }
    evaluateFirstUnreadVisibility();
  }, [
    list,
    visibleMessages,
    convKey,
    identityFpr,
    hasNewerMessages,
    activeUnreadAnchor?.firstUnreadMsgId,
    isFirstUnreadOutsideWindow,
    reportFollowLatest,
    scrollToLatest,
    evaluateFirstUnreadVisibility,
  ]);

  const dateGroups = useMemo(() => {
    const groups: { day: string; items: Message[]; positions: MessageGroupPosition[] }[] = [];
    for (const m of visibleMessages) {
      const day = formatDate(m.createdAt);
      const lastG = groups[groups.length - 1];
      if (lastG && lastG.day === day) lastG.items.push(m);
      else groups.push({ day, items: [m], positions: [] });
    }
    for (const g of groups) {
      g.positions = computeGroupPositions(g.items, activeUnreadAnchor?.firstUnreadMsgId ?? null);
    }
    return groups;
  }, [visibleMessages, activeUnreadAnchor?.firstUnreadMsgId]);

  const showUnreadJumpPill =
    Boolean(activeUnreadAnchor && activeUnreadAnchor.unreadCount > 0) &&
    !unreadJumpDismissed &&
    isFirstUnreadAboveViewport;

  function handleMessageScroll(e: React.UIEvent<HTMLDivElement>) {
    const el = e.currentTarget;
    const distanceToBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    // 窗口尚未贴合最新消息时，滚到当前切片底部不得误标 followLatest=true（防止把未挂载的底部消息提前标已读）
    const atTrueBottom = !hasNewerMessages && distanceToBottom < 48;
    reportFollowLatest(atTrueBottom);
    if (atTrueBottom) {
      const curLast = listRef.current[listRef.current.length - 1] ?? null;
      prevScrollStateRef.current.bottomBaseline = curLast ? { createdAt: curLast.createdAt, id: curLast.id } : null;
      countedTailIdsRef.current.clear();
      setBelowViewportNewCount(0);
    }
    prevScrollStateRef.current.scrollHeight = el.scrollHeight;
    prevScrollStateRef.current.scrollTop = el.scrollTop;
    prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(el);

    if (el.scrollTop > TOP_AUTO_LOAD_THRESHOLD) {
      topAutoLoadArmedRef.current = true;
    } else if (
      prevScrollStateRef.current.initialized &&
      hasOlderMessages &&
      !pendingOlderLoadRef.current &&
      topAutoLoadArmedRef.current &&
      el.scrollHeight > el.clientHeight + 2
    ) {
      loadOlderMessages();
    }

    if (distanceToBottom > BOTTOM_AUTO_LOAD_THRESHOLD) {
      bottomAutoLoadArmedRef.current = true;
    } else if (
      prevScrollStateRef.current.initialized &&
      hasNewerMessages &&
      !pendingNewerLoadRef.current &&
      bottomAutoLoadArmedRef.current &&
      el.scrollHeight > el.clientHeight + 2
    ) {
      loadNewerMessages();
    }

    if (activeUnreadAnchor && !unreadJumpDismissed) {
      if (isFirstUnreadAboveWindow) {
        setIsFirstUnreadAboveViewport(true);
        hasEvaluatedAboveViewportRef.current = true;
      } else if (isFirstUnreadOutsideWindow) {
        setIsFirstUnreadAboveViewport(false);
      } else if (firstUnreadElRef.current) {
        const above = isElementAboveScrollViewport(el, firstUnreadElRef.current);
        setIsFirstUnreadAboveViewport(above);
        if (above) {
          hasEvaluatedAboveViewportRef.current = true;
        } else if (hasEvaluatedAboveViewportRef.current) {
          setUnreadJumpDismissed(true);
        }
      }
    }
  }

  function senderName(m: Message): string {
    if (m.direction === "out") return identity?.name?.trim() || "我";
    if (group) {
      if (m.senderFpr) {
        const c = contacts.find((x) => x.fingerprint === m.senderFpr);
        if (c) return c.name;
        return `联系人 ${m.senderFpr.slice(0, 8)}`;
      }
      return "成员";
    }
    return contact?.name ?? "对方";
  }

  async function sendText(
    text: string,
    opts?: { requiredChannel?: Message["channel"]; requiredEndpointId?: string | null },
  ) {
    if (!canEncrypt) throw new Error("请先连接可用的聊天线路");
    if (contact) {
      const sendOpts =
        opts?.requiredChannel || opts?.requiredEndpointId !== undefined
          ? {
              ...(opts.requiredChannel ? { requiredChannel: opts.requiredChannel } : {}),
              ...(opts.requiredEndpointId !== undefined ? { requiredEndpointId: opts.requiredEndpointId } : {}),
            }
          : undefined;
      await sendMessage(contact, text, endpoint?.id, sendOpts);
    } else if (group) {
      await sendGroupMessage(group, text);
    }
  }

  function assertControlChannelReachable(
    targetMsg: Message,
    mode: "control" | "replace" | "reply" = "control",
  ): { requiredChannel?: Message["channel"]; requiredEndpointId?: string | null } {
    if (isUndecryptedMessage(targetMsg)) {
      throw new Error("该消息尚未成功解密，禁止执行该操作");
    }
    if (!contact) {
      if (mode === "replace" && (targetMsg.channel === "offline" || (targetMsg.status === "local" && targetMsg.channel == null))) {
        return { requiredChannel: "offline", requiredEndpointId: null };
      }
      // R6-1: 群聊同样严格禁止对 channel=null、offline 或缺 endpointId 的旧群行发起在线控制/回复/替换
      if (!targetMsg.channel) {
        throw new Error("历史群消息未记录所属通道，已禁止在线操作；请另发新消息");
      }
      if (targetMsg.channel === "offline") {
        throw new Error("离线生成的群消息不支持在线控制、引用或直接重发，请另发新消息");
      }
      if (targetMsg.channel === "room") {
        const origEpId = typeof targetMsg.endpointId === "string" && targetMsg.endpointId.trim() ? targetMsg.endpointId.trim() : null;
        if (!origEpId) {
          throw new Error("历史群独立房间消息未记录原端点归属，已禁止在线操作；请另发新消息");
        }
        if (!endpoint || endpoint.id !== origEpId) {
          throw new Error("原群消息所属独立房间端点与当前群通道不一致，已禁止跨线路操作");
        }
        if (roomRuntimes[endpoint.id]?.status !== "online") {
          throw new Error("原群消息所属独立房间未连接，请先重连群房间后再操作");
        }
        return { requiredChannel: "room", requiredEndpointId: endpoint.id };
      }
      if (targetMsg.channel === "relay") {
        if (endpoint) {
          throw new Error("原群消息来自私人中继，禁止经独立房间操作");
        }
        if (!relayActive) {
          throw new Error("原群消息来自私人中继，当前中继未连接，请先重连后再操作");
        }
        return { requiredChannel: "relay", requiredEndpointId: null };
      }
      return {};
    }
    // R4-1: 本地待发/离线消息在 replace 模式下固定走本机离线重新生成，绝不联网
    if (mode === "replace" && (targetMsg.channel === "offline" || (targetMsg.status === "local" && targetMsg.channel == null))) {
      return { requiredChannel: "offline", requiredEndpointId: null };
    }
    if (targetMsg.channel === "room") {
      const origEpId = typeof targetMsg.endpointId === "string" && targetMsg.endpointId.trim() ? targetMsg.endpointId.trim() : null;
      // R5-1: 绝不按“当前仅剩 1 个房间端点”猜测历史归属（移除 E1 后绝不把遗留行转往 E2）
      if (!origEpId) {
        throw new Error("历史独立房间消息未记录原端点归属，已拒绝猜测路由；请另发新消息");
      }
      const boundEp = dmEndpoints.find((ep) => ep.id === origEpId);
      if (!boundEp) {
        throw new Error("原消息所属独立房间已不存在，禁止改道其他房间或私人中继");
      }
      if (roomRuntimes[boundEp.id]?.status !== "online") {
        throw new Error(
          mode === "reply"
            ? "原消息来自独立房间，当前独立房间未连接，请先切回或重连对应独立房间，或取消引用改发普通消息"
            : "该消息来自独立房间，当前独立房间未连接，禁止改经私人中继操作",
        );
      }
      return { requiredChannel: "room", requiredEndpointId: boundEp.id };
    }
    if (targetMsg.channel === "relay") {
      if (!relayActive) {
        throw new Error(
          mode === "reply"
            ? "原消息来自私人中继，当前私人中继未连接，请先重连私人中继或取消引用改发普通消息"
            : roomOnline
              ? "该消息来自私人中继，当前私人中继未连接，禁止改经独立房间操作"
              : "该消息来自私人中继，当前私人中继未连接，请先重连私人中继后再操作",
        );
      }
      return { requiredChannel: "relay", requiredEndpointId: null };
    }
    if (targetMsg.channel === "offline") {
      return { requiredChannel: "offline", requiredEndpointId: null };
    }
    // R5-1: channel=null 历史行一律禁止在线派生操作（含控制/引用/在线替换），避免跨线路猜测
    throw new Error("历史消息未记录所属通道（独立房间或私人中继），为避免跨线路混发已禁止在线操作；请另发新消息");
  }

  async function react(message: Message, emoji: Reaction) {
    if (isUndecryptedMessage(message)) return;
    const target = actionTarget(message);
    if (!target || message.actions?.recalled) return;
    const reqRoute = assertControlChannelReachable(message);
    const mine = message.actions?.reactions?.some(r => r.emoji === emoji && r.mine);
    await sendText(
      encodeMessageAction({ ...target, type: "reaction", emoji, active: !mine }),
      reqRoute.requiredChannel || reqRoute.requiredEndpointId !== undefined ? reqRoute : undefined,
    );
  }

  async function doSend() {
    const text = composingText.trim();
    if (!text || sending || !canEncrypt) return;
    setSending(true);
    try {
      if (isActionEnvelope(text) || text.startsWith(ATTACHMENT_MESSAGE_PREFIX)) throw new Error("请勿直接发送内部消息格式");
      if (compose?.type === "replace") {
        if (!source || isUndecryptedMessage(source)) throw new Error("原消息已不可用");
        if (!replaceUndeliveredMessage) throw new Error("当前环境不支持修改替换消息");
        const isOfflineReplace =
          source.channel === "offline" || source.status === "local" || (!onNetwork && !group);
        assertControlChannelReachable(source, "replace");
        const outcome = await replaceUndeliveredMessage(source, text, endpoint?.id, {
          deliveryIntent: isOfflineReplace ? "offline_only" : "online_only",
        });
        if (!outcome || outcome.outcome === "rejected") {
          toast(outcome?.reason || "原消息状态已变化，替换未执行", "error");
          return;
        }
        // R6-7: 同解锁会话内替换提交响应丢失且 DB 探测也失败（unknown）-> 完整保留输入框草稿，绝不清空用户唯一长草稿！
        if (outcome.outcome === "unknown") {
          toast(
            outcome.reason || "替换状态暂无法确认，已保留草稿，请刷新后再决定是否重发或清除",
            "error",
          );
          return;
        }
        cancelCompose();
        if (outcome.outcome === "committed_interrupted") {
          toast(outcome.reason || "替换提交期间会话中断，请重新解锁后确认最新消息状态", "error");
        } else if (outcome.outcome === "replaced_status_pending") {
          toast(outcome.reason || "已替换为新版本但发送失败，状态同步重试中，请稍后再试", "error");
        } else if (outcome.outcome === "replaced_failed") {
          toast(outcome.reason || "已替换为新版本但发送失败，可在新消息上重试", "error");
        } else if (outcome.outcome === "replaced_offline") {
          toast("已替换本机旧版本并重新生成密文，请复制发给对方", "success");
        }
        return;
      }
      const target = source && actionTarget(source);
      if (compose && !target) throw new Error("原消息已不可用");
      const reqRoute =
        compose?.type === "edit" && source
          ? assertControlChannelReachable(source, "control")
          : compose?.type === "reply" && source
            ? assertControlChannelReachable(source, "reply")
            : {};
      await sendText(
        compose && target ? encodeMessageAction({ ...target, type: compose.type, text }) : text,
        reqRoute.requiredChannel || reqRoute.requiredEndpointId !== undefined ? reqRoute : undefined,
      );
      if (compose?.type !== "edit") setInput((draft) => draft === input ? "" : draft);
      if (compose) cancelCompose();
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setSending(false);
    }
  }

  async function pasteCiphertext(pasted?: string) {
    if (pasting) return;
    setPasting(true);
    try {
      const text = pasted ?? await pasteText();
      if (!text) {
        toast("剪贴板为空或没有读取权限", "error");
        return;
      }
      const report = await receivePaste(text, contact?.id ?? null);
      reportReceive(report, toast);
    } catch (error) {
      toast(error instanceof Error ? error.message : "无法读取密文，请重试", "error");
    } finally {
      setPasting(false);
    }
  }

  async function sendSelectedFiles(files: File[]) {
    if (!files.length || sending) return;
    if (compose) return toast("请先完成或取消回复、编辑，再发送附件", "info");
    // I-3: 在首次 await（含混合选中的 .pigeon-file 导入）之前即捕获批次号与身份/会话快照，切换会话、锁屏或卸载后永久失效
    const batchId = ++sendBatchSeqRef.current;
    const expectedSenderFpr = liveSessionRef.current.identityFpr;
    const expectedContactId = liveSessionRef.current.contactId;
    const expectedPeerFpr = liveSessionRef.current.contactFpr;
    const expectedGroupId = liveSessionRef.current.groupId;
    const isBatchStillValid = () => {
      if (unmountedRef.current) return false;
      const live = liveSessionRef.current;
      return (
        sendBatchSeqRef.current === batchId &&
        live.unlocked &&
        live.identityFpr === expectedSenderFpr &&
        live.contactId === expectedContactId &&
        live.contactFpr === expectedPeerFpr &&
        live.groupId === expectedGroupId
      );
    };

    const offlineCipherFiles = files.filter((f) => f.name.toLowerCase().endsWith(".pigeon-file"));
    const normalFiles = files.filter((f) => !f.name.toLowerCase().endsWith(".pigeon-file"));

    if (offlineCipherFiles.length > 0 && unlocked) {
      setImportingFile(true);
      try {
        for (const f of offlineCipherFiles) {
          if (!isBatchStillValid()) return;
          await importOfflineEncryptedFile(f, expectedContactId);
          if (!isBatchStillValid()) return;
        }
      } catch (e) {
        if (isBatchStillValid()) {
          toast(e instanceof Error ? e.message : String(e), "error");
        }
      } finally {
        if (!unmountedRef.current) {
          setImportingFile(false);
        }
      }
    }

    if (!isBatchStillValid()) return;
    if (!normalFiles.length) return;
    if (!canEncrypt) {
      toast("当前会话尚未就绪，暂无法加密发送文件", "error");
      return;
    }

    const captionDraft = input.trim();

    setSending(true);
    try {
      let captionUsed = false;
      for (let i = 0; i < normalFiles.length; i++) {
        if (!isBatchStillValid()) return;
        const prepared = await maybeCompressImageFile(normalFiles[i], {
          enabled: settings?.compressImages !== false,
        });
        if (!isBatchStillValid()) return;
        const res = await sendFile(
          {
            contact,
            group,
            preferredEndpointId: endpoint?.id,
            expectedSenderFpr: expectedSenderFpr || undefined,
            expectedPeerFpr: expectedPeerFpr || undefined,
          },
          prepared.file,
          { caption: !captionUsed && captionDraft ? captionDraft : undefined },
        );
        if (!isBatchStillValid()) return;
        if (res.exportedPath !== null && !captionUsed && captionDraft) {
          captionUsed = true;
          setInput((draft) => (draft === input ? "" : draft));
        }
      }
    } catch (e) {
      if (isBatchStillValid()) {
        toast(String(e).replace(/^Error:\s*/, ""), "error");
      }
    } finally {
      if (!unmountedRef.current && sendBatchSeqRef.current === batchId) {
        setSending(false);
      }
    }
  }

  function onPickFiles(e: React.ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (picked.length) void sendSelectedFiles(picked);
  }

  async function onPickOfflineFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || importingFile) return;
    setImportingFile(true);
    try {
      await importOfflineEncryptedFile(file, contact?.id ?? null);
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setImportingFile(false);
    }
  }

  function onDragEnter(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dragDepthRef.current += 1;
    setDragging(true);
  }

  function onDragOver(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
  }

  function onDragLeave(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragging(false);
  }

  function onDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    dragDepthRef.current = 0;
    setDragging(false);
    const dropped = Array.from(e.dataTransfer?.files ?? []);
    if (dropped.length) void sendSelectedFiles(dropped);
  }

  function onPasteArea(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    const text = e.clipboardData.getData("text");
    if (text.includes("BEGIN PIGEON MESSAGE")) {
      e.preventDefault();
      void pasteCiphertext(text);
    }
  }

  // 移动端左边缘右滑返回会话列表
  function onTouchStart(e: React.TouchEvent<HTMLDivElement>) {
    if (e.touches.length !== 1) return;
    const t = e.touches[0];
    if (t.clientX <= 28) {
      swipeStartRef.current = { x: t.clientX, y: t.clientY };
    } else {
      swipeStartRef.current = null;
    }
  }
  function onTouchEnd(e: React.TouchEvent<HTMLDivElement>) {
    if (!swipeStartRef.current || e.changedTouches.length !== 1) return;
    const t = e.changedTouches[0];
    const dx = t.clientX - swipeStartRef.current.x;
    const dy = Math.abs(t.clientY - swipeStartRef.current.y);
    swipeStartRef.current = null;
    if (dx > 72 && dy < 48 && window.innerWidth < 768) {
      setView(null);
    }
  }

  const placeholder = !canEncrypt
    ? waitingForPeer && onNetwork ? "等待其他成员加入…" : "当前无法发送消息"
    : group ? "为所有群成员加密消息…" : "写一条加密消息…";
  const showWarnings = endpoint && !roomOnline;
  const myRoomRole =
    group && endpoint
      ? runtime?.myRole ?? runtime?.members.find((m) => m.fingerprint === identity?.fingerprint)?.role
      : undefined;
  const isRoomAdmin = myRoomRole === "owner" || myRoomRole === "admin";
  const pendingJoinCount = isRoomAdmin ? (runtime?.pendingJoinCount ?? 0) : 0;

  return (
    <div className="chat-layout">
      <div
        className="chat"
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
        onTouchStart={onTouchStart}
        onTouchEnd={onTouchEnd}
      >
        {dragging && (
          <div className="drop-overlay" aria-live="polite">
            <div className="drop-overlay-card">
              <Icon name="paperclip" size={26} className="text-clay" />
              <p className="text-[1rem] font-semibold text-ink">松开以端到端加密发送文件</p>
              <p className="text-[0.8125rem] text-muted">流式分片加密传输（受房间存储配额与本机磁盘空间约束）；拖入 .pigeon-file 将自动解密导入</p>
            </div>
          </div>
        )}
        <header ref={pageHeadingRef} className="page-heading">
          {sidebarCollapsed && onExpandSidebar && (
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
          <BackButton />
          <button
            type="button"
            className="chat-title"
            onClick={() => setShowDetail((v) => !v)}
            title={group ? "群组信息 (⌘I)" : "联系人详情 (⌘I)"}
          >
            <span className="relative">
              <Avatar name={title} size={38} group={!!group} />
              {peerOnline && <span className="presence" title="对方在线" />}
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex items-center gap-2">
                <strong className="truncate">{title}</strong>
                {contact?.verified && <span className="trust-stamp"><Icon name="verified" size={13} />已验证</span>}
                {group && <span className="shrink-0 text-xs text-muted tabular-nums">{group.members.length} 位成员</span>}
              </span>
              <span className="chat-channel">
                {contact && onNetwork ? (
                  <>
                    <span className="dot" data-status={peerOnline ? "online" : "offline"} />
                    <span className={peerOnline ? "text-safe" : "text-muted"}>
                      {peerOnline ? "在线" : "离线"}
                    </span>
                    <span className="mx-1 text-faint">·</span>
                    <Icon name="lock" size={11} className="channel-lock-icon" />
                    <span className={roomOnline && transport === "http" ? "text-sync" : ""}>{channel}</span>
                  </>
                ) : (
                  <>
                    <Icon name="lock" size={11} className="channel-lock-icon" />
                    <span className={roomOnline && transport === "http" ? "text-sync" : ""}>{channel}</span>
                    {group && onNetwork && groupOnlineCount > 0 && (
                      <span className="whitespace-nowrap text-safe tabular-nums"> · {groupOnlineCount} 人在线</span>
                    )}
                  </>
                )}
                {contact && !contact.publicKey ? " · 缺少公钥" : pq
                  ? <span className="whitespace-nowrap text-safe"> · 抗量子加密</span>
                  : " · 端到端加密"}
              </span>
            </span>
          </button>
          {endpoint && <InviteButton compact endpoint={endpoint} />}
          <button
            ref={searchBtnRef}
            type="button"
            className="icon-button"
            aria-pressed={searchOpen}
            aria-expanded={searchOpen}
            data-testid="chat-search-toggle"
            disabled={!unlocked}
            onClick={() => setSearchOpen((v) => !v)}
            aria-label="搜索消息"
            title="搜索消息 (⌘F)"
          >
            <Icon name="search" size={19} />
          </button>
          <button
            type="button"
            className="icon-button"
            aria-pressed={showDetail}
            onClick={() => setShowDetail((v) => !v)}
            aria-label={group ? "群组信息" : "联系人详情"}
            title={group ? "群组信息 (⌘I)" : "联系人详情 (⌘I)"}
          >
            <Icon name="info" size={19} />
          </button>
        </header>

        <div className="chat-notices" aria-live="polite">
          {pendingJoinCount > 0 && (
            <div className="approval-bar">
              <span>有 {pendingJoinCount} 条入群申请待审批</span>
              <button type="button" className="quiet-action text-clay" onClick={() => setShowDetail(true)}>
                查看审批
              </button>
            </div>
          )}
          {identity?.revokedAt && <p className="notice danger">本身份已吊销，无法发送消息。</p>}
          {security?.revoked && <p className="notice danger">联系人已被吊销（{security.revoked.reason}），无法发送消息。</p>}
          {contact && !contact.publicKey && <p className="notice">请先添加对方的公钥，再加密发送消息。</p>}
          {contact && dmEndpoints.length > 1 && (
            <div className="notice flex flex-wrap items-center justify-between gap-2">
              <span>该联系人绑定了 {dmEndpoints.length} 条私聊线路：</span>
              <select
                aria-label="选择私聊房间线路"
                className="rounded-md border border-line bg-paper px-2 py-1 text-xs text-ink"
                value={endpoint?.id ?? ""}
                onChange={(e) => setView({ type: "chat", contactId: contact.id, endpointId: e.target.value })}
              >
                {dmEndpoints.map((ep) => {
                  const st = roomRuntimes[ep.id]?.status ?? "disconnected";
                  return (
                    <option key={ep.id} value={ep.id}>
                      {ep.name}（{roomStatusLabel[st]}）
                    </option>
                  );
                })}
              </select>
            </div>
          )}
          {group && !groupPq && group.members.length > 1 && (
            <p className="notice">群内包含仅支持经典 PGP 的成员，当前群消息将使用传统 OpenPGP 加密（无抗量子层）。</p>
          )}
          {showWarnings && (
            <div className="notice flex items-center gap-2">
              <span className="flex-1">房间节点{roomStatusLabel[runtime?.status ?? "disconnected"]}。{runtime?.lastError}</span>
              {runtime?.status !== "connecting" && <button type="button" className="quiet-action shrink-0" onClick={() => reconnectRoomEndpoint(endpoint.id)}>重连</button>}
            </div>
          )}
          {group && !endpoint && !onNetwork && (
            <p className="notice">{archived ? "节点已移除，可查看本地记录。" : "请在会话列表底部连接私人中继，再发送群消息。"}</p>
          )}
        </div>

        {searchOpen && unlocked && (
          <ChatSearchPanel
            unlocked={unlocked}
            messages={messages}
            contacts={contacts}
            groups={groups}
            currentConvKey={convKey}
            identityName={identity?.name}
            scope={searchScope}
            onScopeChange={setSearchScope}
            query={searchQuery}
            onQueryChange={setSearchQuery}
            dateFrom={searchDateFrom}
            onDateFromChange={setSearchDateFrom}
            dateTo={searchDateTo}
            onDateToChange={setSearchDateTo}
            activeResultKey={activeSearchResultKey}
            onSelectResult={handleSelectSearchResult}
            onClose={closeSearchPanel}
          />
        )}

        <ChatToastDock />

        <div className="message-viewport">
          {showUnreadJumpPill && activeUnreadAnchor && (
            <button
              type="button"
              className="floating-scroll-pill unread-jump-pill"
              data-testid="unread-jump-pill"
              onClick={jumpToFirstUnread}
            >
              <Icon name="chevronUp" size={14} />
              <span className="tabular-nums">
                {activeUnreadAnchor.unreadCount > 99 ? "99+" : activeUnreadAnchor.unreadCount} 条未读消息
              </span>
            </button>
          )}

          <div
            className="message-scroll"
            ref={scrollRef}
            onScroll={handleMessageScroll}
          >
            <div className="message-stream" ref={streamRef}>
              {hiddenPrefsCorrupted && (
                <div
                  className="mx-auto my-6 max-w-md rounded-xl border border-danger/30 bg-blush/50 p-4 text-left text-xs leading-5 text-ink space-y-2.5"
                  role="alert"
                  data-testid="hidden-prefs-corrupted-chat-banner"
                >
                  <div className="font-semibold text-danger">本机隐藏消息记录读取失败</div>
                  <p className="text-body">
                    为防止已在本机隐藏的敏感消息重新暴露，已暂时遮蔽本会话与搜索内容，原始加密数据已完整保留且未被覆盖。
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {typeof retryLoadConversationPreferences === "function" && (
                      <button
                        type="button"
                        className="button primary text-xs"
                        disabled={recoveringHidden}
                        onClick={async () => {
                          setRecoveringHidden(true);
                          try {
                            const res = await retryLoadConversationPreferences();
                            if (res.hiddenOk) toast("已成功恢复本机隐藏列表", "success");
                            else toast("重试读取隐藏列表仍失败，原加密数据已保留", "error");
                          } finally {
                            setRecoveringHidden(false);
                          }
                        }}
                      >
                        {recoveringHidden ? "正在重试…" : "重试读取"}
                      </button>
                    )}
                    {typeof resetCorruptedPreferences === "function" && (
                      <button
                        type="button"
                        className="button secondary text-xs text-danger"
                        disabled={recoveringHidden}
                        onClick={() => setConfirmResetHidden(true)}
                      >
                        重置隐藏列表
                      </button>
                    )}
                  </div>
                </div>
              )}
              {!hiddenPrefsCorrupted && list.length === 0 && !visiblePartials.length && pendingOutgoingTransfers.length === 0 && (
                <div className="empty-chat">
                  <PigeonIcon />
                  <h2>{group ? "还没有群消息" : "还没有消息"}</h2>
                  <p className="prose-copy">
                    {group
                      ? waitingForPeer
                        ? endpoint ? "复制邀请链接给其他成员，等他们加入后再发消息。" : "在群组信息中邀请联系人，等他们加入后再发消息。"
                        : "密鸽会为每位成员加密群消息。"
                      : onNetwork
                        ? "在下方写下第一条消息，密鸽会在本机加密后发送。"
                        : "生成密文后，复制并发给对方。收到回复时，选取「粘贴密文」。"}
                  </p>
                </div>
              )}
              {hasOlderMessages && (
                <div className="chat-window-edge">
                  <button
                    type="button"
                    className="quiet-action text-xs text-muted"
                    data-testid="load-older-messages"
                    onClick={loadOlderMessages}
                  >
                    <Icon name="chevronUp" size={14} />
                    <span className="tabular-nums">加载更早消息（还有 {hiddenOlderCount} 条）</span>
                  </button>
                </div>
              )}
              {dateGroups.map(({ day, items, positions }) => (
                <section key={day}>
                  <h2 className="day-rule">{day}</h2>
                  {items.map((message, idx) => {
                    const bubble = (
                      <MessageBubble
                        message={message}
                        sender={senderName(message)}
                        groupPosition={positions[idx]}
                        isDirectChat={!group}
                        onCompose={canEncrypt && !sending ? (type) => {
                          if (isUndecryptedMessage(message)) {
                            toast("该消息尚未成功解密，禁止执行该操作", "error");
                            return;
                          }
                          if (type === "edit" || type === "replace") {
                            try {
                              assertControlChannelReachable(message, type === "replace" ? "replace" : "control");
                            } catch (err) {
                              toast(err instanceof Error ? err.message : String(err), "error");
                              return;
                            }
                          }
                          setEditText(type === "edit" || type === "replace" ? message.body : "");
                          setCompose({ type, id: message.id });
                        } : undefined}
                        onJump={jumpToMessageInCurrent}
                        onReaction={emoji => react(message, emoji)}
                        onRemove={type => {
                          if (type === "recall") {
                            try {
                              assertControlChannelReachable(message);
                            } catch (err) {
                              toast(err instanceof Error ? err.message : String(err), "error");
                              return;
                            }
                          }
                          setRemoval({ type, id: message.id });
                        }}
                      />
                    );
                    return (
                      <React.Fragment key={message.id}>
                        {activeUnreadAnchor && message.id === activeUnreadAnchor.firstUnreadMsgId && (
                          <div
                            ref={firstUnreadElRef}
                            className="unread-divider"
                            data-testid="unread-divider"
                            role="separator"
                            aria-label="以下为未读消息"
                          >
                            <span>以下为未读消息</span>
                          </div>
                        )}
                        {highlightedMsgId === message.id ? (
                          <div className="message-search-highlight-wrap" data-search-highlight="true">
                            {bubble}
                          </div>
                        ) : (
                          bubble
                        )}
                      </React.Fragment>
                    );
                  })}
                </section>
              ))}
              {hasNewerMessages && (
                <div className="chat-window-edge chat-window-edge--bottom">
                  <button
                    type="button"
                    className="quiet-action text-xs text-muted"
                    data-testid="load-newer-messages"
                    onClick={loadNewerMessages}
                  >
                    <Icon name="chevronDown" size={14} />
                    <span className="tabular-nums">加载更新消息（还有 {hiddenNewerCount} 条）</span>
                  </button>
                  <button
                    type="button"
                    className="quiet-action text-xs text-clay"
                    data-testid="jump-to-latest-inline"
                    onClick={scrollToLatest}
                  >
                    回到最新
                  </button>
                </div>
              )}
              {pendingOutgoingTransfers.map((transfer) => {
                const transferKey = transfer.storageId ?? transfer.fileId;
                const total = Math.max(1, transfer.totalChunks || 1);
                const completed = Math.min(total, transfer.completedChunks || 0);
                const pct = Math.min(100, Math.round((completed / total) * 100));
                const stageLabel =
                  transfer.stage === "hashing"
                    ? "正在校验并加密本地副本…"
                    : transfer.stage === "verifying"
                      ? "正在校验文件完整性…"
                      : "正在加密上传文件…";
                return (
                  <article
                    key={transferKey}
                    className="message"
                    data-direction="out"
                    data-grouped="single"
                    data-testid="pending-upload-card"
                  >
                    <div className="message-row">
                      <div className="message-body">
                        <div className="message-bubble-wrap">
                          <div className="letter attachment-letter">
                            <div className="attachment-card">
                              <span className="attachment-icon" aria-hidden="true">
                                <Icon name="paperclip" size={18} />
                              </span>
                              <div className="attachment-meta">
                                <div className="attachment-name" title={transfer.name}>{transfer.name}</div>
                                <div className="attachment-sub">
                                  <span>{formatFileSize(transfer.size)}</span>
                                  {total > 1 && <span>· {total} 片</span>}
                                </div>
                              </div>
                              <button
                                type="button"
                                className="quiet-action shrink-0 text-clay"
                                onClick={() => cancelFileTransfer(transferKey)}
                              >
                                取消
                              </button>
                            </div>
                            <div className="attachment-progress-wrap" role="status" aria-live="polite">
                              <div
                                className="attachment-progress"
                                role="progressbar"
                                aria-label={stageLabel}
                                aria-valuemin={0}
                                aria-valuemax={100}
                                aria-valuenow={pct}
                              >
                                <div className="attachment-progress-bar" style={{ width: `${pct}%` }} />
                              </div>
                              <div className="mt-1 flex items-center justify-between text-[0.75rem] text-muted tabular-nums">
                                <span>{stageLabel}</span>
                                <span className="font-mono">{completed}/{total} · {pct}%</span>
                              </div>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          </div>

          {belowViewportNewCount > 0 ? (
            <button
              type="button"
              className="floating-scroll-pill new-messages-pill"
              data-testid="new-messages-pill"
              onClick={scrollToLatest}
            >
              <Icon name="chevronDown" size={14} />
              <span className="tabular-nums">
                {belowViewportNewCount > 1
                  ? `${belowViewportNewCount > 99 ? "99+" : belowViewportNewCount} 条新消息`
                  : "查看新消息"}
              </span>
            </button>
          ) : hasNewerMessages ? (
            <button
              type="button"
              className="floating-scroll-pill new-messages-pill"
              data-testid="jump-to-latest-pill"
              onClick={scrollToLatest}
            >
              <Icon name="chevronDown" size={14} />
              <span>回到最新</span>
            </button>
          ) : null}
        </div>
        <PartialBanner contactId={contact?.id ?? null} groupId={group?.id ?? null} />
        {removing && removal && (
          <ConfirmDialog
            title={removal.type === "recall" ? "撤回这条消息？" : "仅在本机删除？"}
            action={removal.type === "recall" ? "撤回" : "仅本机删除"}
            description={removal.type === "recall"
              ? "支持撤回且收到操作的设备会隐藏原文。旧版客户端、已保存的副本与导出的文件仍可能保留内容。"
              : "仅从这台设备的会话和搜索中隐藏。其他设备与加密存储中的原件会保留。"}
            onClose={() => setRemoval(null)}
            onConfirm={async () => {
              if (removal.type === "hide") {
                const idx = list.findIndex((m) => m.id === removing.id);
                const adjacentId =
                  idx >= 0 ? (list[idx + 1]?.id ?? list[idx - 1]?.id ?? null) : null;
                await hideLocalMessage(removing);
                // I-9: 隐藏消息后焦点显式移至相邻消息的可见操作入口、输入框，或输入框不可用时兜底落至会话头稳定按钮
                requestAnimationFrame(() => {
                  if (adjacentId !== null) {
                    const adjBtn = streamRef.current?.querySelector<HTMLButtonElement>(
                      `[data-msg-id="${adjacentId}"] .message-more-btn`,
                    );
                    if (adjBtn && !adjBtn.disabled) {
                      adjBtn.focus({ preventScroll: true });
                      return;
                    }
                  }
                  if (textarea.current && !textarea.current.disabled) {
                    textarea.current.focus({ preventScroll: true });
                    return;
                  }
                  const headerFallback =
                    (searchBtnRef.current && !searchBtnRef.current.disabled ? searchBtnRef.current : null) ??
                    pageHeadingRef.current?.querySelector<HTMLButtonElement>("button:not(:disabled)") ??
                    null;
                  headerFallback?.focus({ preventScroll: true });
                });
                return;
              }
              const target = actionTarget(removing);
              if (!target || removing.direction !== "out" || target.targetSender !== identityFpr || removing.actions?.recalled)
                throw new Error("原消息已不可用");
              const reqRoute = assertControlChannelReachable(removing);
              await sendText(
                encodeMessageAction({ ...target, type: "recall" }),
                reqRoute.requiredChannel || reqRoute.requiredEndpointId !== undefined ? reqRoute : undefined,
              );
            }}
          />
        )}
        {confirmResetHidden && typeof resetCorruptedPreferences === "function" && (
          <ConfirmDialog
            title="确认重置本机隐藏列表？"
            action="确认重置"
            description="重置后将清空损坏的本机隐藏记录，此前仅在本机隐藏的消息会重新在会话与搜索中显示。若希望保留隐藏状态，请取消并稍后重试读取。"
            onClose={() => setConfirmResetHidden(false)}
            onConfirm={async () => {
              await resetCorruptedPreferences("hidden");
              toast("已重置本机隐藏列表", "info");
            }}
          />
        )}
        <div className="composer">
          {compose && source && (
            <div className="compose-action" role="status">
              <div className="min-w-0 flex-1">
                <div className="flex min-w-0 items-center gap-2">
                  <strong className="shrink-0">
                    {compose.type === "reply"
                      ? "正在回复"
                      : compose.type === "replace"
                        ? source.channel === "offline" || source.status === "local" || (!onNetwork && !group)
                          ? "正在修改并重新生成"
                          : "正在修改并重发"
                        : "正在编辑"}
                  </strong>
                  <span className="min-w-0 flex-1 truncate">{messagePreview(source)}</span>
                </div>
                {compose.type === "replace" && (
                  <p className="mt-0.5 text-xs text-muted" data-testid="replace-honest-notice">
                    仅替换本机未确认版本，若对方已收到旧密文则无法撤回旧副本
                    {source.actions?.reply ? ` · 将保留原回复引用：${source.actions.reply.preview}` : ""}
                  </p>
                )}
              </div>
              <button type="button" className="icon-button" aria-label="取消回复或编辑" onClick={cancelCompose}>
                <Icon name="x" size={16} />
              </button>
            </div>
          )}
          <textarea
            ref={textarea}
            aria-label="消息"
            rows={2}
            placeholder={placeholder}
            value={composingText}
            readOnly={!!compose && sending}
            disabled={!canEncrypt}
            onChange={(e) =>
              compose?.type === "edit" || compose?.type === "replace"
                ? setEditText(e.target.value)
                : setInput(e.target.value)
            }
            onFocus={() => {
              if (!followLatest.current) return;
              if (typeof requestAnimationFrame === "function") {
                requestAnimationFrame(() => {
                  if (followLatest.current) scrollToLatest();
                });
              } else {
                scrollToLatest();
              }
            }}
            onPaste={onPasteArea}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing && e.keyCode !== 229
                  && (!window.matchMedia?.("(pointer: coarse)").matches || e.ctrlKey || e.metaKey)) {
                e.preventDefault();
                void doSend();
              }
            }}
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                className="quiet-action"
                onClick={() => fileInputRef.current?.click()}
                disabled={!canEncrypt || sending || !!compose}
                title="选择文件或图片端到端加密发送（流式分片传输）"
              >
                <Icon name="paperclip" size={16} />发送文件
              </button>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                hidden
                aria-label="选择要加密发送的文件"
                onChange={onPickFiles}
              />
              <input
                ref={offlineInputRef}
                type="file"
                accept=".pigeon-file,.json"
                hidden
                aria-label="导入离线密文文件"
                onChange={onPickOfflineFile}
              />
              {onNetwork ? (
                <div className="relative">
                  <button
                    ref={cipherBtnRef}
                    type="button"
                    className="quiet-action"
                    aria-haspopup="menu"
                    aria-expanded={Boolean(cipherMenuPos)}
                    aria-label="更多密文工具"
                    title="离线密文块与 .pigeon-file 导入"
                    disabled={!unlocked}
                    onClick={() => {
                      if (cipherMenuPos) {
                        setCipherMenuPos(null);
                        return;
                      }
                      const rect = cipherBtnRef.current?.getBoundingClientRect();
                      setCipherMenuPos({
                        x: rect ? rect.left : 24,
                        y: rect ? rect.top : 120,
                      });
                    }}
                  >
                    {pasting || importingFile ? <Spinner /> : <Icon name="more" size={16} />}
                    <span>密文工具</span>
                  </button>
                  {cipherMenuPos && (
                    <ContextMenu
                      x={cipherMenuPos.x}
                      y={cipherMenuPos.y}
                      anchorEl={cipherBtnRef.current}
                      toggleTrigger
                      alignAbove
                      label="密文工具"
                      onClose={() => setCipherMenuPos(null)}
                      items={[
                        {
                          id: "paste-cipher",
                          label: pasting ? "读取中…" : "粘贴密文块",
                          icon: "paste",
                          disabled: pasting || !unlocked,
                          onSelect: () => { void pasteCiphertext(); },
                        },
                        {
                          id: "import-pigeon-file",
                          label: importingFile ? "导入中…" : "导入 .pigeon-file 密文文件",
                          icon: "upload",
                          disabled: importingFile || !unlocked,
                          onSelect: () => { offlineInputRef.current?.click(); },
                        },
                      ]}
                    />
                  )}
                </div>
              ) : (
                <>
                  <button
                    type="button"
                    className="quiet-action"
                    onClick={() => void pasteCiphertext()}
                    disabled={pasting || !unlocked}
                    title="从剪贴板读取密文块"
                  >
                    {pasting ? <Spinner /> : <Icon name="paste" size={16} />}
                    {pasting ? "读取中…" : "粘贴密文"}
                  </button>
                  <button
                    type="button"
                    className="quiet-action"
                    onClick={() => offlineInputRef.current?.click()}
                    disabled={importingFile || !unlocked}
                    title="导入 .pigeon-file 离线加密文件"
                  >
                    {importingFile ? <Spinner /> : <Icon name="upload" size={16} />}
                    {importingFile ? "导入中…" : "导入密文文件"}
                  </button>
                </>
              )}
            </div>
            {canEncrypt && <span className="composer-hint ml-auto mr-2 text-xs text-muted">Enter {sendAction} · Shift + Enter 换行</span>}
            <button type="button" className="button primary ml-auto sm:ml-0" onClick={doSend} disabled={!canEncrypt || sending || !composingText.trim()}>
              {sending ? <Spinner /> : <Icon name={onNetwork || group ? "send" : "lock"} size={16} />}
              {sending ? "加密中…" : sendAction}
            </button>
          </div>
        </div>
      </div>

      {showDetail && contact && (
        <ContactDetail contact={contact} suspended={historySyncOpen} onClose={() => setShowDetail(false)} />
      )}
      {showDetail && group && (
        <GroupDetail group={group} suspended={historySyncOpen} onClose={() => setShowDetail(false)} />
      )}
    </div>
  );
}

// 接收结果统一提示
export function reportReceive(r: ReceiveReport, toast: (t: string, k?: "info" | "success" | "error") => void) {
  if (r.noBlocks) {
    toast("没有检测到密鸽密文块", "error");
    return;
  }
  const details = [...r.errors];
  for (const p of r.progress) {
    const parts: string[] = [`消息 ${p.msgId}：已收 ${p.have}/${p.total} 块`];
    if (p.missing.length) parts.push(`缺块 ${p.missing.join("、")}`);
    if (p.corrupt.length) parts.push(`损坏 ${p.corrupt.join("、")}（需对方重发）`);
    details.push(parts.join("，"));
  }
  if (r.duplicates > 0) details.push(`${r.duplicates} 条消息此前已收到，已忽略`);
  if (r.addedCount > 0) details.push(`成功接收并解密 ${r.addedCount} 条消息`);
  if (details.length) toast(details.join("。"), r.errors.length ? "error" : r.addedCount ? "success" : "info");
}
