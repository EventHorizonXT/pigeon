// 聊天视图：私聊（联系人）与群聊统一组件
// 头部、消息分组流、写信栏（按在线/离线语境自适应）、宽屏非模态检查器、移动端边缘右滑返回
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useStore, type ReceiveReport } from "../lib/store";
import { formatDate, type Contact, type Group, type Message } from "../lib/types";
import { compareMessagesChronologically, type UnreadAnchor } from "../lib/messageOrdering";
import { Avatar, BackButton, Icon, PigeonIcon, Spinner, roomStatusLabel, transportLabel } from "./common";
import { InviteButton } from "./RoomWaitingView";
import { parseContactBundle } from "../lib/km";
import { formatFileSize, parseAttachmentMessage } from "../lib/fileTransfer";
import { maybeCompressImageFile } from "../lib/imageCompress";
import MessageBubble, { type MessageGroupPosition } from "./MessageBubble";
import { pasteText } from "../lib/platform";
import ContactDetail from "./ContactDetail";
import GroupDetail from "./GroupDetail";

const GROUP_WINDOW_MS = 3 * 60 * 1000;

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

function PartialBanner({ contactId, groupId }: { contactId: number | null; groupId: string | null }) {
  const { partials, clearPartial } = useStore();
  const mine = partials.filter((p) => p.contextContactId === (groupId ? null : contactId));
  if (mine.length === 0) return null;
  return (
    <div className="partials">
      {mine.map((p) => {
        const received = Object.keys(JSON.parse(p.received)).length;
        return (
          <div key={p.msgId} className="notice flex items-center gap-2">
            <Icon name="inbox" size={15} />
            <span className="tabular-nums">
              已收到 {received}/{p.total} 块，可分次粘贴剩余密文（{p.msgId}）
            </span>
            <button
              type="button"
              className="quiet-action ml-auto shrink-0"
              onClick={() => clearPartial(p.msgId)}
              title="放弃这条未完成的消息"
            >
              放弃
            </button>
          </div>
        );
      })}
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
  onFollowLatestChange?: (following: boolean) => void;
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
    sendMessage,
    sendGroupMessage,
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
  const pendingOutgoingTransfers = useMemo(() => {
    const renderedKeys = new Set<string>();
    for (const m of list) {
      if (m.direction !== "out") continue;
      const att = parseAttachmentMessage(m.body);
      if (!att) continue;
      if (att.storageId) renderedKeys.add(att.storageId);
      if (att.fileId) renderedKeys.add(att.fileId);
    }
    return Object.values(fileTransfers ?? {}).filter((t) => {
      if (t.direction !== "out" || t.status !== "sending") return false;
      const belongsHere = group
        ? t.groupId === group.id
        : contact
          ? t.contactId === contact.id
          : false;
      if (!belongsHere) return false;
      const sid = t.storageId ?? t.fileId;
      return !renderedKeys.has(sid) && !renderedKeys.has(t.fileId);
    });
  }, [contact, fileTransfers, group, list]);
  const listRef = useRef(list);
  listRef.current = list;
  const convKey = contact ? `chat:${contact.id}` : group ? `group:${group.id}` : null;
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
  const [cipherMenuOpen, setCipherMenuOpen] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const firstUnreadElRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const offlineInputRef = useRef<HTMLInputElement>(null);
  const cipherMenuRef = useRef<HTMLDivElement>(null);
  const dragDepthRef = useRef(0);
  const swipeStartRef = useRef<{ x: number; y: number } | null>(null);
  const followLatest = useRef(true);
  const lastReportedFollowRef = useRef(true);
  const [belowViewportNewCount, setBelowViewportNewCount] = useState(0);
  const [unreadJumpDismissed, setUnreadJumpDismissed] = useState(false);
  const [isFirstUnreadAboveViewport, setIsFirstUnreadAboveViewport] = useState(false);
  const hasEvaluatedAboveViewportRef = useRef(false);
  const prevAnchorFirstIdRef = useRef<number | null>(null);
  const prevScrollStateRef = useRef<{
    ids: Set<number>;
    lastId: number | null;
    lastCreatedAt: number;
    bottomBaseline: { createdAt: number; id: number } | null;
    scrollHeight: number;
    scrollTop: number;
    anchor: { msgId: number; top: number } | null;
    initialized: boolean;
  }>({
    ids: new Set(),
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
      if (lastReportedFollowRef.current !== following) {
        lastReportedFollowRef.current = following;
        onFollowLatestChange?.(following);
      }
    },
    [onFollowLatestChange],
  );

  const activeUnreadAnchor = useMemo(() => {
    if (!unreadAnchor || unreadAnchor.unreadCount <= 0) return null;
    if (convKey && unreadAnchor.convKey !== convKey) return null;
    if (!list.some((m) => m.id === unreadAnchor.firstUnreadMsgId)) return null;
    return unreadAnchor;
  }, [unreadAnchor, convKey, list]);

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

  // 点击外部或按 Escape 关闭写信栏密文工具菜单
  useEffect(() => {
    if (!cipherMenuOpen) return;
    const onOutside = (event: PointerEvent) => {
      if (cipherMenuRef.current && !cipherMenuRef.current.contains(event.target as Node)) {
        setCipherMenuOpen(false);
      }
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setCipherMenuOpen(false);
    };
    document.addEventListener("pointerdown", onOutside);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onOutside);
      window.removeEventListener("keydown", onKey);
    };
  }, [cipherMenuOpen]);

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
  const sendAction = onNetwork || group ? "发送" : "生成密文";
  const visiblePartials = partials.filter((p) => p.contextContactId === (contact?.id ?? null));

  const scrollToLatest = useCallback(() => {
    const scroll = scrollRef.current;
    if (scroll) {
      scroll.scrollTop = Math.max(0, scroll.scrollHeight - scroll.clientHeight);
      prevScrollStateRef.current.scrollHeight = scroll.scrollHeight;
      prevScrollStateRef.current.scrollTop = scroll.scrollTop;
      prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scroll);
    }
    const curLast = listRef.current[listRef.current.length - 1] ?? null;
    prevScrollStateRef.current.bottomBaseline = curLast ? { createdAt: curLast.createdAt, id: curLast.id } : null;
    reportFollowLatest(true);
    setBelowViewportNewCount(0);
  }, [reportFollowLatest]);

  // 软键盘弹出 / VisualViewport 缩放时保持跟底滚动
  useEffect(() => {
    const onViewportResize = () => {
      if (!followLatest.current) return;
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(() => {
          if (followLatest.current) scrollToLatest();
        });
      } else {
        scrollToLatest();
      }
    };
    window.addEventListener("pigeon:viewport-resize", onViewportResize);
    return () => window.removeEventListener("pigeon:viewport-resize", onViewportResize);
  }, [scrollToLatest]);

  const evaluateFirstUnreadVisibility = useCallback(() => {
    const scrollEl = scrollRef.current;
    const targetEl = firstUnreadElRef.current;
    if (!scrollEl || !targetEl || !activeUnreadAnchor) {
      setIsFirstUnreadAboveViewport(false);
      return;
    }
    const above = isElementAboveScrollViewport(scrollEl, targetEl);
    setIsFirstUnreadAboveViewport(above);
    if (above) {
      hasEvaluatedAboveViewportRef.current = true;
    }
  }, [activeUnreadAnchor]);

  const jumpToFirstUnread = useCallback(() => {
    const scrollEl = scrollRef.current;
    const targetEl = firstUnreadElRef.current;
    reportFollowLatest(false);
    setUnreadJumpDismissed(true);
    setIsFirstUnreadAboveViewport(false);
    if (!scrollEl || !targetEl) return;
    const scrollBehavior: ScrollBehavior =
      typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches
        ? "auto"
        : "smooth";
    const elTop = getElementTopInScrollContainer(scrollEl, targetEl);
    if (elTop !== null) {
      const targetScrollTop = Math.max(0, elTop - 12);
      if (typeof scrollEl.scrollTo === "function") {
        try {
          scrollEl.scrollTo({ top: targetScrollTop, behavior: scrollBehavior });
        } catch {
          scrollEl.scrollTop = targetScrollTop;
        }
      } else {
        scrollEl.scrollTop = targetScrollTop;
      }
      prevScrollStateRef.current.scrollTop = targetScrollTop;
      prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(scrollEl);
    } else if (typeof targetEl.scrollIntoView === "function") {
      targetEl.scrollIntoView({ behavior: scrollBehavior, block: "start" });
    }
  }, [reportFollowLatest]);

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
  }, [activeUnreadAnchor?.firstUnreadMsgId, activeUnreadAnchor?.unreadCount, list.length, evaluateFirstUnreadVisibility]);

  // 智能滚动管理：首次进入滚动到底部；回填旧队列消息插入视口上方时保持阅读位置不跳动；底部新消息按跟底状态决定自动滚动或显示底部胶囊
  useLayoutEffect(() => {
    const scrollEl = scrollRef.current;
    const prev = prevScrollStateRef.current;
    const last = list[list.length - 1] ?? null;

    if (!prev.initialized) {
      if (list.length > 0) {
        scrollToLatest();
        prev.ids = new Set(list.map((m) => m.id));
        prev.lastId = last?.id ?? null;
        prev.lastCreatedAt = last?.createdAt ?? 0;
        prev.bottomBaseline = last ? { createdAt: last.createdAt, id: last.id } : null;
        prev.scrollHeight = scrollEl?.scrollHeight ?? 0;
        prev.scrollTop = scrollEl?.scrollTop ?? 0;
        prev.initialized = true;
        evaluateFirstUnreadVisibility();
      }
      return;
    }

    const added: Message[] = [];
    for (const m of list) {
      if (!prev.ids.has(m.id)) added.push(m);
    }

    if (added.length > 0) {
      const appendedAtBottom: Message[] = [];
      const backfilledAbove: Message[] = [];
      // 向上翻阅时以离底瞬间的基线 frontier 区分「底部并发新消息」与「上方历史回填」，避免后解码的较早实时新消息被误判为上方回填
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

      if (backfilledAbove.length > 0 && !followLatest.current && scrollEl) {
        // 优先使用锚点消息偏移差补偿，防止同时插入上方回填与底部新消息时把底部高度错误累加进 scrollTop
        let adjustedByAnchor = false;
        const prevAnchor = prev.anchor;
        if (prevAnchor !== null) {
          const anchorEl = scrollEl.querySelector<HTMLElement>(`[data-msg-id="${prevAnchor.msgId}"]`);
          if (anchorEl) {
            const nextTop = getElementTopInScrollContainer(scrollEl, anchorEl);
            if (nextTop !== null) {
              const anchorDelta = nextTop - prevAnchor.top;
              if (anchorDelta !== 0) {
                scrollEl.scrollTop = Math.max(0, scrollEl.scrollTop + anchorDelta);
              }
              adjustedByAnchor = true;
            }
          }
        }
        if (!adjustedByAnchor && appendedAtBottom.length === 0) {
          const delta = scrollEl.scrollHeight - prev.scrollHeight;
          if (delta > 0) {
            scrollEl.scrollTop += delta;
          }
        }
      }

      if (appendedAtBottom.length > 0) {
        if (followLatest.current || appendedAtBottom.some((m) => m.direction === "out")) {
          scrollToLatest();
        } else {
          const newInCount = appendedAtBottom.filter((m) => m.direction === "in").length;
          if (newInCount > 0) {
            setBelowViewportNewCount((c) => c + newInCount);
          }
        }
      } else if (backfilledAbove.length > 0 && followLatest.current) {
        scrollToLatest();
      }
    }

    prev.ids = new Set(list.map((m) => m.id));
    prev.lastId = last?.id ?? null;
    prev.lastCreatedAt = last?.createdAt ?? 0;
    if (followLatest.current) {
      prev.bottomBaseline = last ? { createdAt: last.createdAt, id: last.id } : null;
    }
    if (scrollEl) {
      prev.scrollHeight = scrollEl.scrollHeight;
      prev.scrollTop = scrollEl.scrollTop;
      prev.anchor = captureFirstVisibleMessageAnchor(scrollEl);
    }
    evaluateFirstUnreadVisibility();
  }, [list, scrollToLatest, evaluateFirstUnreadVisibility]);

  const dateGroups = useMemo(() => {
    const groups: { day: string; items: Message[]; positions: MessageGroupPosition[] }[] = [];
    for (const m of list) {
      const day = formatDate(m.createdAt);
      const lastG = groups[groups.length - 1];
      if (lastG && lastG.day === day) lastG.items.push(m);
      else groups.push({ day, items: [m], positions: [] });
    }
    for (const g of groups) {
      g.positions = computeGroupPositions(g.items, activeUnreadAnchor?.firstUnreadMsgId ?? null);
    }
    return groups;
  }, [list, activeUnreadAnchor?.firstUnreadMsgId]);

  const showUnreadJumpPill =
    Boolean(activeUnreadAnchor && activeUnreadAnchor.unreadCount > 0) &&
    !unreadJumpDismissed &&
    isFirstUnreadAboveViewport;

  function handleMessageScroll(e: React.UIEvent<HTMLDivElement>) {
    const el = e.currentTarget;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
    reportFollowLatest(atBottom);
    if (atBottom) {
      const curLast = listRef.current[listRef.current.length - 1] ?? null;
      prevScrollStateRef.current.bottomBaseline = curLast ? { createdAt: curLast.createdAt, id: curLast.id } : null;
      setBelowViewportNewCount(0);
    }
    prevScrollStateRef.current.scrollHeight = el.scrollHeight;
    prevScrollStateRef.current.scrollTop = el.scrollTop;
    prevScrollStateRef.current.anchor = captureFirstVisibleMessageAnchor(el);

    if (activeUnreadAnchor && !unreadJumpDismissed && firstUnreadElRef.current) {
      const above = isElementAboveScrollViewport(el, firstUnreadElRef.current);
      setIsFirstUnreadAboveViewport(above);
      if (above) {
        hasEvaluatedAboveViewportRef.current = true;
      } else if (hasEvaluatedAboveViewportRef.current) {
        setUnreadJumpDismissed(true);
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

  async function doSend() {
    const text = input.trim();
    if (!text || sending || !canEncrypt) return;
    setSending(true);
    try {
      if (contact) await sendMessage(contact, text, endpoint?.id);
      else if (group) await sendGroupMessage(group, text);
      setInput((draft) => draft === input ? "" : draft);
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
        <header className="page-heading">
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
            <div className="message-stream">
              {list.length === 0 && !visiblePartials.length && pendingOutgoingTransfers.length === 0 && (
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
              {dateGroups.map(({ day, items, positions }) => (
                <section key={day}>
                  <h2 className="day-rule">{day}</h2>
                  {items.map((message, idx) => (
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
                      <MessageBubble
                        message={message}
                        sender={senderName(message)}
                        groupPosition={positions[idx]}
                        isDirectChat={!group}
                      />
                    </React.Fragment>
                  ))}
                </section>
              ))}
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

          {belowViewportNewCount > 0 && (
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
          )}
        </div>
        <PartialBanner contactId={contact?.id ?? null} groupId={group?.id ?? null} />
        <div className="composer">
          <textarea
            aria-label="消息"
            rows={2}
            placeholder={placeholder}
            value={input}
            disabled={!canEncrypt}
            onChange={(e) => setInput(e.target.value)}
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
                disabled={!canEncrypt || sending}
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
                <div className="relative" ref={cipherMenuRef}>
                  <button
                    type="button"
                    className="quiet-action"
                    aria-haspopup="menu"
                    aria-expanded={cipherMenuOpen}
                    aria-label="更多密文工具"
                    title="离线密文块与 .pigeon-file 导入"
                    disabled={!unlocked}
                    onClick={() => setCipherMenuOpen((v) => !v)}
                  >
                    {pasting || importingFile ? <Spinner /> : <Icon name="more" size={16} />}
                    <span>密文工具</span>
                  </button>
                  {cipherMenuOpen && (
                    <div className="composer-popover" role="menu" aria-label="密文工具">
                      <button
                        type="button"
                        role="menuitem"
                        className="context-menu-item"
                        disabled={pasting || !unlocked}
                        onClick={() => {
                          setCipherMenuOpen(false);
                          void pasteCiphertext();
                        }}
                      >
                        <Icon name="paste" size={15} />
                        <span>{pasting ? "读取中…" : "粘贴密文块"}</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="context-menu-item"
                        disabled={importingFile || !unlocked}
                        onClick={() => {
                          setCipherMenuOpen(false);
                          offlineInputRef.current?.click();
                        }}
                      >
                        <Icon name="upload" size={15} />
                        <span>{importingFile ? "导入中…" : "导入 .pigeon-file 密文文件"}</span>
                      </button>
                    </div>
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
            <button type="button" className="button primary ml-auto sm:ml-0" onClick={doSend} disabled={!canEncrypt || sending || !input.trim()}>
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
