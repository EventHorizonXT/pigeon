// 本机纯内存消息搜索面板（支持当前/全部会话、正文与附件名、日期筛选与结果跳转）
import React, { useEffect, useMemo, useRef } from "react";
import { Icon } from "./common";
import { BACK_PRIORITY, useBackHandler } from "../lib/backNavigation";
import {
  formatSearchResultTimestamp,
  searchMessagesInMemory,
  type ChatSearchResult,
  type ChatSearchScope,
} from "./chatLocalSearch";
import type { Contact, Group, Message } from "../lib/types";
import "./chatViewExtras.css";

export interface ChatSearchPanelProps {
  unlocked: boolean;
  messages: Record<string, Message[]>;
  contacts: readonly Contact[];
  groups: readonly Group[];
  currentConvKey: string | null;
  identityName?: string;
  scope: ChatSearchScope;
  onScopeChange: (scope: ChatSearchScope) => void;
  query: string;
  onQueryChange: (query: string) => void;
  dateFrom: string;
  onDateFromChange: (value: string) => void;
  dateTo: string;
  onDateToChange: (value: string) => void;
  activeResultKey: string | null;
  onSelectResult: (result: ChatSearchResult) => void;
  onClose: () => void;
}

function renderHighlightedSnippet(text: string, start: number, length: number): React.ReactNode {
  if (start < 0 || length <= 0 || start + length > text.length) {
    return text;
  }
  return (
    <>
      {text.slice(0, start)}
      <mark className="chat-search-mark">{text.slice(start, start + length)}</mark>
      {text.slice(start + length)}
    </>
  );
}

export default function ChatSearchPanel({
  unlocked,
  messages,
  contacts,
  groups,
  currentConvKey,
  identityName,
  scope,
  onScopeChange,
  query,
  onQueryChange,
  dateFrom,
  onDateFromChange,
  dateTo,
  onDateToChange,
  activeResultKey,
  onSelectResult,
  onClose,
}: ChatSearchPanelProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  useBackHandler(unlocked, onClose, { priority: BACK_PRIORITY.VIEW + 5 });

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const outcome = useMemo(() => {
    if (!unlocked) {
      return { results: [], truncated: false, invalidDateRange: false };
    }
    return searchMessagesInMemory({
      messages,
      contacts,
      groups,
      criteria: {
        scope,
        query,
        dateFrom,
        dateTo,
        currentConvKey,
        identityName,
      },
    });
  }, [unlocked, messages, contacts, groups, scope, query, dateFrom, dateTo, currentConvKey, identityName]);

  if (!unlocked) return null;

  const hasCriteria = Boolean(query.trim() || dateFrom.trim() || dateTo.trim());
  const activeIdx = activeResultKey
    ? outcome.results.findIndex((r) => r.key === activeResultKey)
    : -1;

  const stepResult = (delta: 1 | -1) => {
    if (outcome.results.length === 0) return;
    const len = outcome.results.length;
    const nextIdx = activeIdx === -1 ? (delta > 0 ? 0 : len - 1) : (activeIdx + delta + len) % len;
    onSelectResult(outcome.results[nextIdx]);
  };

  return (
    <section
      className="chat-search-panel"
      data-testid="chat-search-panel"
      aria-label="本机消息搜索"
      onKeyDown={(e) => {
        if (e.nativeEvent.isComposing || e.keyCode === 229) return;
        if (e.key === "Escape" || ((e.metaKey || e.ctrlKey) && e.key === ".")) {
          e.preventDefault();
          e.stopPropagation();
          onClose();
        }
      }}
    >
      <div className="chat-search-row">
        <div className="chat-search-input-wrap">
          <Icon name="search" size={14} className="shrink-0 text-muted" />
          <input
            ref={inputRef}
            type="search"
            className="chat-search-input"
            data-testid="chat-search-input"
            aria-label="搜索消息正文或附件名"
            placeholder="搜索正文或附件名…"
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                e.preventDefault();
                stepResult(e.shiftKey ? -1 : 1);
              }
            }}
          />
          {query && (
            <button
              type="button"
              className="icon-button"
              aria-label="清空搜索词"
              onClick={() => {
                onQueryChange("");
                inputRef.current?.focus();
              }}
            >
              <Icon name="x" size={14} />
            </button>
          )}
        </div>

        <div className="chat-search-scope" role="group" aria-label="搜索范围">
          <button
            type="button"
            className="chat-search-scope-btn"
            data-testid="chat-search-scope-current"
            aria-pressed={scope === "current"}
            onClick={() => onScopeChange("current")}
          >
            当前会话
          </button>
          <button
            type="button"
            className="chat-search-scope-btn"
            data-testid="chat-search-scope-all"
            aria-pressed={scope === "all"}
            onClick={() => onScopeChange("all")}
          >
            全部会话
          </button>
        </div>

        <button
          type="button"
          className="icon-button"
          aria-label="关闭搜索"
          data-testid="chat-search-close"
          onClick={onClose}
        >
          <Icon name="x" size={16} />
        </button>
      </div>

      <div className="chat-search-dates">
        <label className="chat-search-date-field">
          <span>从</span>
          <input
            type="date"
            className="chat-search-date-input"
            data-testid="chat-search-date-from"
            aria-label="开始日期"
            value={dateFrom}
            onChange={(e) => onDateFromChange(e.target.value)}
          />
        </label>
        <label className="chat-search-date-field">
          <span>至</span>
          <input
            type="date"
            className="chat-search-date-input"
            data-testid="chat-search-date-to"
            aria-label="结束日期"
            value={dateTo}
            onChange={(e) => onDateToChange(e.target.value)}
          />
        </label>
        {(dateFrom || dateTo) && (
          <button
            type="button"
            className="quiet-action text-xs"
            onClick={() => {
              onDateFromChange("");
              onDateToChange("");
            }}
          >
            清除日期
          </button>
        )}
        <span className="ml-auto text-[0.6875rem] text-muted">仅本机内存检索，不落盘</span>
      </div>

      {hasCriteria && (
        <div className="chat-search-meta" aria-live="polite">
          {outcome.invalidDateRange ? (
            <span className="text-danger" data-testid="chat-search-error">
              开始日期不能晚于结束日期
            </span>
          ) : outcome.results.length === 0 ? (
            <span data-testid="chat-search-empty">暂无匹配消息</span>
          ) : (
            <span className="tabular-nums" data-testid="chat-search-count">
              {outcome.truncated
                ? `已显示最近 ${outcome.results.length} 条匹配，请缩小条件`
                : `共 ${outcome.results.length} 条匹配`}
            </span>
          )}
          {outcome.results.length > 0 && (
            <div className="flex items-center gap-1">
              <button
                type="button"
                className="quiet-action text-xs"
                data-testid="chat-search-prev"
                aria-label="上一条匹配"
                onClick={() => stepResult(-1)}
              >
                <Icon name="chevronUp" size={14} />
                上一条
              </button>
              <button
                type="button"
                className="quiet-action text-xs"
                data-testid="chat-search-next"
                aria-label="下一条匹配"
                onClick={() => stepResult(1)}
              >
                <Icon name="chevronDown" size={14} />
                下一条
              </button>
            </div>
          )}
        </div>
      )}

      {outcome.results.length > 0 && (
        <div className="chat-search-results" role="group" aria-label="搜索结果" data-testid="chat-search-results">
          {outcome.results.map((item) => (
            <button
              key={item.key}
              type="button"
              aria-current={item.key === activeResultKey ? "true" : undefined}
              className="chat-search-result"
              data-testid={`chat-search-result-${item.convKey}-${item.messageId}`}
              data-active={item.key === activeResultKey ? "true" : undefined}
              onClick={() => onSelectResult(item)}
            >
              <span className="chat-search-result-head">
                <span className="chat-search-result-title">
                  {scope === "all" ? item.convTitle : item.senderLabel}
                </span>
                {scope === "all" && (
                  <span className="chat-search-result-badge">
                    {item.convKind === "group" ? "群聊" : "私聊"}
                  </span>
                )}
                {item.isAttachment && (
                  <span className="chat-search-result-badge">附件</span>
                )}
                <span className="chat-search-result-time">
                  {formatSearchResultTimestamp(item.createdAt)}
                </span>
              </span>
              <span className="chat-search-result-snippet">
                {item.isAttachment && <Icon name="paperclip" size={12} className="shrink-0 text-muted" />}
                <span className="truncate">
                  {renderHighlightedSnippet(item.snippet, item.matchStart, item.matchLength)}
                </span>
              </span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
