import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { compareMessagesChronologically } from "../lib/messageOrdering";
import type { Message } from "../lib/types";

export const MESSAGE_PAGE_SIZE = 80;
export const MAX_MOUNTED_MESSAGES = 160;
export const UNREAD_JUMP_CONTEXT_COUNT = 12;
export const SEARCH_JUMP_CONTEXT_COUNT = 20;

export interface MessageBoundary {
  id: number;
  createdAt: number;
}

export interface MessageWindowState {
  convKey: string | null;
  /** 为 true 时始终从索引 0 开始渲染（仅在短会话或总条数 <= maxMounted 时启用，保证上方历史回填立即呈现） */
  showAllOlder: boolean;
  /** 为 true 时尾部跟随最新消息；为 false 时由 endBoundary 固定尾部，形成双向有界窗口 */
  pinnedToLatest: boolean;
  /** 当前渲染窗口最早一条消息的锚点 */
  startBoundary: MessageBoundary | null;
  /** 当 pinnedToLatest 为 false 时，当前渲染窗口最后一条消息（含）的锚点 */
  endBoundary: MessageBoundary | null;
}

export interface MessageWindowRange {
  startIndex: number;
  endIndex: number;
}

export interface UseChatMessageWindowOptions {
  pageSize?: number;
  maxMounted?: number;
  followLatest?: boolean;
  /** 仅用于初始化窗口（如跨会话搜索跳转直接落到目标消息附近，避免先挂载最新 80 条再闪跳） */
  initialRevealMsgId?: number | null;
  initialRevealContextBefore?: number;
}

function boundaryOf(message: Message): MessageBoundary {
  return { id: message.id, createdAt: message.createdAt };
}

function findMessageIndexById(list: readonly Message[], msgId: number): number {
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].id === msgId) return i;
  }
  return -1;
}

export function findBoundaryIndex(
  list: readonly Message[],
  boundary: MessageBoundary,
  pageSize = MESSAGE_PAGE_SIZE,
): number {
  const len = list.length;
  if (len === 0) return 0;

  let lo = 0;
  let hi = len;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compareMessagesChronologically(list[mid], boundary) < 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  if (lo < len && list[lo].id === boundary.id) {
    return lo;
  }

  // 若边界消息时间戳变化或输入未严格有序，兜底按 id 线性定位
  const exactIdx = findMessageIndexById(list, boundary.id);
  if (exactIdx !== -1) return exactIdx;

  // 边界消息已被删除：优先停留在其后第一条消息；若其后也已清空则重新锚定至最新一页
  if (lo < len) return lo;

  let firstGe = -1;
  for (let i = 0; i < len; i++) {
    if (compareMessagesChronologically(list[i], boundary) >= 0) {
      if (firstGe === -1 || compareMessagesChronologically(list[i], list[firstGe]) < 0) {
        firstGe = i;
      }
    }
  }
  return firstGe !== -1 ? firstGe : Math.max(0, len - pageSize);
}

export function findEndBoundaryExclusive(
  list: readonly Message[],
  boundary: MessageBoundary,
  pageSize = MESSAGE_PAGE_SIZE,
): number {
  const len = list.length;
  if (len === 0) return 0;

  let lo = 0;
  let hi = len;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compareMessagesChronologically(list[mid], boundary) <= 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  if (lo > 0 && list[lo - 1].id === boundary.id) {
    return lo;
  }

  const exactIdx = findMessageIndexById(list, boundary.id);
  if (exactIdx !== -1) return exactIdx + 1;

  if (lo > 0) return lo;

  // 若所有剩余消息都晚于已删除的尾边界，回落到最前一页，避免空窗
  let lastLe = -1;
  for (let i = 0; i < len; i++) {
    if (compareMessagesChronologically(list[i], boundary) <= 0) {
      if (lastLe === -1 || compareMessagesChronologically(list[i], list[lastLe]) > 0) {
        lastLe = i;
      }
    }
  }
  return lastLe !== -1 ? lastLe + 1 : Math.min(len, pageSize);
}

function buildStateFromRange(
  convKey: string | null,
  list: readonly Message[],
  startIndex: number,
  endIndex: number,
  maxMounted = MAX_MOUNTED_MESSAGES,
): MessageWindowState {
  const len = list.length;
  if (len === 0) {
    return {
      convKey,
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    };
  }
  const safeStart = Math.max(0, Math.min(startIndex, len - 1));
  const safeEnd = Math.max(safeStart + 1, Math.min(endIndex, len));
  const pinnedToLatest = safeEnd >= len;
  // 仅当触顶且整体在单页/有界上限内且贴合尾部时启用 showAllOlder，避免长会话上方回填持续撑爆窗口
  const showAllOlder = safeStart === 0 && pinnedToLatest && safeEnd <= maxMounted;
  return {
    convKey,
    showAllOlder,
    pinnedToLatest,
    startBoundary: boundaryOf(list[safeStart]),
    endBoundary: pinnedToLatest ? null : boundaryOf(list[safeEnd - 1]),
  };
}

export function resolveWindowRange(
  list: readonly Message[],
  state: MessageWindowState,
  pageSize = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
  preferTailOnCap = true,
): MessageWindowRange {
  const len = list.length;
  if (len === 0) return { startIndex: 0, endIndex: 0 };
  const cap = Math.max(pageSize, maxMounted);

  let endIndex =
    state.pinnedToLatest || state.endBoundary === null
      ? len
      : findEndBoundaryExclusive(list, state.endBoundary, pageSize);
  let startIndex = state.showAllOlder
    ? 0
    : state.startBoundary === null
      ? Math.max(0, endIndex - pageSize)
      : findBoundaryIndex(list, state.startBoundary, pageSize);

  if (startIndex >= endIndex) {
    startIndex = Math.max(0, len - pageSize);
    endIndex = len;
  }

  if (endIndex - startIndex > cap) {
    if (preferTailOnCap && state.pinnedToLatest) {
      startIndex = endIndex - cap;
    } else {
      endIndex = startIndex + cap;
    }
  }

  return { startIndex, endIndex };
}

export function resolveWindowStartIndex(
  list: readonly Message[],
  state: MessageWindowState,
  pageSize = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
): number {
  return resolveWindowRange(list, state, pageSize, maxMounted).startIndex;
}

export function computeInitialWindowState(
  convKey: string | null,
  list: readonly Message[],
  pageSize = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
  initialRevealMsgId?: number | null,
  initialRevealContextBefore = SEARCH_JUMP_CONTEXT_COUNT,
): MessageWindowState {
  if (list.length === 0) {
    return {
      convKey,
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    };
  }
  if (initialRevealMsgId != null) {
    const targetIdx = findMessageIndexById(list, initialRevealMsgId);
    if (targetIdx !== -1) {
      const cap = Math.max(pageSize, maxMounted);
      const targetSize = Math.min(pageSize, cap);
      let startIdx = Math.max(0, targetIdx - Math.max(0, initialRevealContextBefore));
      const endIdx = Math.min(list.length, startIdx + targetSize);
      if (endIdx === list.length) {
        startIdx = Math.max(0, endIdx - targetSize);
      }
      return buildStateFromRange(convKey, list, startIdx, endIdx, cap);
    }
  }
  const startIdx = Math.max(0, list.length - pageSize);
  return buildStateFromRange(convKey, list, startIdx, list.length, maxMounted);
}

export function computeExpandedWindowState(
  convKey: string | null,
  prev: MessageWindowState,
  list: readonly Message[],
  step = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
): MessageWindowState {
  if (list.length === 0) {
    return {
      convKey,
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    };
  }
  const cap = Math.max(step, maxMounted);
  const base = prev.convKey === convKey ? prev : computeInitialWindowState(convKey, list, step, cap);
  const { startIndex, endIndex } = resolveWindowRange(list, base, step, cap, false);
  if (startIndex <= 0) {
    return base.showAllOlder || (endIndex < list.length && base.startBoundary?.id === list[0].id)
      ? base
      : buildStateFromRange(convKey, list, 0, endIndex, cap);
  }
  const nextStart = Math.max(0, startIndex - step);
  const nextEnd = endIndex - nextStart > cap ? Math.min(list.length, nextStart + cap) : endIndex;
  return buildStateFromRange(convKey, list, nextStart, nextEnd, cap);
}

export function computeNewerWindowState(
  convKey: string | null,
  prev: MessageWindowState,
  list: readonly Message[],
  step = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
): MessageWindowState {
  if (list.length === 0) {
    return {
      convKey,
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    };
  }
  const cap = Math.max(step, maxMounted);
  const base = prev.convKey === convKey ? prev : computeInitialWindowState(convKey, list, step, cap);
  const { startIndex, endIndex } = resolveWindowRange(list, base, step, cap, true);
  if (endIndex >= list.length) {
    return base.pinnedToLatest ? base : buildStateFromRange(convKey, list, startIndex, list.length, cap);
  }
  const nextEnd = Math.min(list.length, endIndex + step);
  const nextStart = nextEnd - startIndex > cap ? Math.max(0, nextEnd - cap) : startIndex;
  return buildStateFromRange(convKey, list, nextStart, nextEnd, cap);
}

export function computeRevealWindowState(
  convKey: string | null,
  prev: MessageWindowState,
  list: readonly Message[],
  targetMsgId: number,
  contextBefore = UNREAD_JUMP_CONTEXT_COUNT,
  pageSize = MESSAGE_PAGE_SIZE,
  maxMounted = MAX_MOUNTED_MESSAGES,
): MessageWindowState {
  if (list.length === 0) {
    return {
      convKey,
      showAllOlder: false,
      pinnedToLatest: true,
      startBoundary: null,
      endBoundary: null,
    };
  }
  const cap = Math.max(pageSize, maxMounted);
  const base = prev.convKey === convKey ? prev : computeInitialWindowState(convKey, list, pageSize, cap);
  const targetIdx = findMessageIndexById(list, targetMsgId);
  if (targetIdx === -1) return base;

  const { startIndex, endIndex } = resolveWindowRange(list, base, pageSize, cap, false);
  // 目标已在当前窗口内时保持窗口不变，仅交给调用方滚动定位
  if (targetIdx >= startIndex && targetIdx < endIndex) {
    return base;
  }

  const targetSize = Math.min(pageSize, cap);
  let nextStart = Math.max(0, targetIdx - Math.max(0, contextBefore));
  const nextEnd = Math.min(list.length, nextStart + targetSize);
  if (nextEnd === list.length) {
    nextStart = Math.max(0, nextEnd - targetSize);
  }
  return buildStateFromRange(convKey, list, nextStart, nextEnd, cap);
}

export function useChatMessageWindow(
  convKey: string | null,
  list: Message[],
  optionsOrPageSize: number | UseChatMessageWindowOptions = MESSAGE_PAGE_SIZE,
) {
  const opts: UseChatMessageWindowOptions =
    typeof optionsOrPageSize === "number" ? { pageSize: optionsOrPageSize } : optionsOrPageSize;
  const pageSize = opts.pageSize ?? MESSAGE_PAGE_SIZE;
  const maxMounted = Math.max(pageSize, opts.maxMounted ?? MAX_MOUNTED_MESSAGES);
  const followLatest = opts.followLatest ?? true;

  const [state, setState] = useState<MessageWindowState>(() =>
    computeInitialWindowState(
      convKey,
      list,
      pageSize,
      maxMounted,
      opts.initialRevealMsgId,
      opts.initialRevealContextBefore,
    ),
  );
  const listRef = useRef(list);
  listRef.current = list;
  const pendingInitialRevealRef = useRef<{ convKey: string | null; msgId: number; contextBefore: number } | null>(
    opts.initialRevealMsgId != null
      ? {
          convKey,
          msgId: opts.initialRevealMsgId,
          contextBefore: opts.initialRevealContextBefore ?? SEARCH_JUMP_CONTEXT_COUNT,
        }
      : null,
  );
  if (pendingInitialRevealRef.current && pendingInitialRevealRef.current.convKey !== convKey) {
    pendingInitialRevealRef.current = null;
  }

  // 切换会话（即使未改变 React key）时在当前渲染帧立即重置到目标会话最新一页，避免闪出旧会话锚点
  const effectiveState =
    state.convKey === convKey
      ? state
      : computeInitialWindowState(
          convKey,
          list,
          pageSize,
          maxMounted,
          opts.initialRevealMsgId,
          opts.initialRevealContextBefore,
        );

  const { startIndex: windowStartIndex, endIndex: windowEndIndex } = resolveWindowRange(
    list,
    effectiveState,
    pageSize,
    maxMounted,
    followLatest,
  );
  const visibleMessages = useMemo(
    () =>
      windowStartIndex <= 0 && windowEndIndex >= list.length
        ? list
        : list.slice(windowStartIndex, windowEndIndex),
    [list, windowStartIndex, windowEndIndex],
  );
  const hiddenOlderCount = windowStartIndex;
  const hiddenNewerCount = Math.max(0, list.length - windowEndIndex);
  const hasOlderMessages = hiddenOlderCount > 0;
  const hasNewerMessages = hiddenNewerCount > 0;

  useLayoutEffect(() => {
    if (state.convKey !== convKey) {
      setState(
        computeInitialWindowState(
          convKey,
          list,
          pageSize,
          maxMounted,
          opts.initialRevealMsgId,
          opts.initialRevealContextBefore,
        ),
      );
      return;
    }
    if (list.length === 0) {
      if (state.showAllOlder || !state.pinnedToLatest || state.startBoundary !== null || state.endBoundary !== null) {
        setState({
          convKey,
          showAllOlder: false,
          pinnedToLatest: true,
          startBoundary: null,
          endBoundary: null,
        });
      }
      return;
    }

    // 异步首帧消息到达时，若尚有跨会话初始跳转目标，直接定位到目标附近
    const pendingInit = pendingInitialRevealRef.current;
    if (pendingInit && pendingInit.convKey === convKey) {
      const targetIdx = findMessageIndexById(list, pendingInit.msgId);
      pendingInitialRevealRef.current = null;
      if (targetIdx !== -1) {
        setState(
          computeInitialWindowState(
            convKey,
            list,
            pageSize,
            maxMounted,
            pendingInit.msgId,
            pendingInit.contextBefore,
          ),
        );
        return;
      }
    }

    const first = list[windowStartIndex];
    const last = list[windowEndIndex - 1];
    const shouldPinLatest = windowEndIndex >= list.length;
    const expectedEndBoundary = shouldPinLatest ? null : last;
    const shouldShowAllOlder = windowStartIndex === 0 && shouldPinLatest && windowEndIndex <= maxMounted;

    const startChanged =
      !shouldShowAllOlder &&
      (state.startBoundary?.id !== first.id || state.startBoundary.createdAt !== first.createdAt);
    const endChanged =
      state.pinnedToLatest !== shouldPinLatest ||
      (expectedEndBoundary === null
        ? state.endBoundary !== null
        : state.endBoundary?.id !== expectedEndBoundary.id ||
          state.endBoundary.createdAt !== expectedEndBoundary.createdAt);
    const showAllChanged = state.showAllOlder !== shouldShowAllOlder;

    // 边界删除、时间漂移或有界裁剪后，立即固定当前实际显示边界，避免后续追加时发生跳变
    if (startChanged || endChanged || showAllChanged) {
      setState(buildStateFromRange(convKey, list, windowStartIndex, windowEndIndex, maxMounted));
    }
  }, [
    convKey,
    list,
    pageSize,
    maxMounted,
    state,
    windowStartIndex,
    windowEndIndex,
    opts.initialRevealMsgId,
    opts.initialRevealContextBefore,
  ]);

  const loadOlder = useCallback((): boolean => {
    const currentList = listRef.current;
    if (currentList.length === 0) return false;
    const { startIndex } = resolveWindowRange(currentList, effectiveState, pageSize, maxMounted, false);
    if (startIndex <= 0) return false;
    setState((prev) => computeExpandedWindowState(convKey, prev, listRef.current, pageSize, maxMounted));
    return true;
  }, [convKey, effectiveState, pageSize, maxMounted]);

  const loadNewer = useCallback((): boolean => {
    const currentList = listRef.current;
    if (currentList.length === 0) return false;
    const { endIndex } = resolveWindowRange(currentList, effectiveState, pageSize, maxMounted, true);
    if (endIndex >= currentList.length) return false;
    setState((prev) => computeNewerWindowState(convKey, prev, listRef.current, pageSize, maxMounted));
    return true;
  }, [convKey, effectiveState, pageSize, maxMounted]);

  const jumpToLatest = useCallback((): void => {
    pendingInitialRevealRef.current = null;
    setState(computeInitialWindowState(convKey, listRef.current, pageSize, maxMounted));
  }, [convKey, pageSize, maxMounted]);

  const revealMessage = useCallback(
    (targetMsgId: number, contextBefore = UNREAD_JUMP_CONTEXT_COUNT): boolean => {
      const currentList = listRef.current;
      if (currentList.length === 0) return false;
      const next = computeRevealWindowState(
        convKey,
        effectiveState,
        currentList,
        targetMsgId,
        contextBefore,
        pageSize,
        maxMounted,
      );
      if (next === effectiveState) return false;
      setState((prev) =>
        computeRevealWindowState(
          convKey,
          prev,
          listRef.current,
          targetMsgId,
          contextBefore,
          pageSize,
          maxMounted,
        ),
      );
      return true;
    },
    [convKey, effectiveState, pageSize, maxMounted],
  );

  return {
    visibleMessages,
    windowStartIndex,
    windowEndIndex,
    hiddenOlderCount,
    hiddenNewerCount,
    hasOlderMessages,
    hasNewerMessages,
    loadOlder,
    loadNewer,
    jumpToLatest,
    revealMessage,
  };
}
