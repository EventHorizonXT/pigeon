// 离线与传输中心独立组件：整合排队中、待导入、待补分片和可重试任务，直接复用已有 Store 状态与操作
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { tauri } from "../lib/db";
import {
  buildTerminalTransferKey,
  probeAttachmentSlots,
  type AttachmentProbeResult,
} from "../lib/migrationChecklist";
import { useStore } from "../lib/store";
import {
  buildTransferCenterSummary,
  collectTransferStorageIds,
  formatRelayQueueSummary,
  type TransferFilter,
  type TransferItem,
} from "../lib/transferCenter";
import { shortTime } from "../lib/types";
import { DiscardPartialDialog, Field, Icon, Spinner, inputCls, secondaryBtnCls } from "./common";
import "./transferCenter.css";

const FILTER_LABELS: ReadonlyArray<{ id: TransferFilter; label: string }> = [
  { id: "all", label: "全部" },
  { id: "queued", label: "排队中" },
  { id: "pending_import", label: "待导入" },
  { id: "missing_chunks", label: "待补分片" },
  { id: "retryable", label: "可重试" },
];

const ORIGINAL_TONE: Record<TransferItem["originalState"], "ok" | "warn" | "danger" | "muted"> = {
  saved: "ok",
  missing: "warn",
  unverified: "danger",
  probe_error: "danger",
  checking: "muted",
  not_applicable: "muted",
};

export default function TransferCenter({ active = true }: { active?: boolean } = {}) {
  const {
    messages = {},
    partials = [],
    fileTransfers = {},
    contacts = [],
    groups = [],
    relayStatus,
    relayQueueStats = null,
    relayQueueStatsUpdatedAt = null,
    refreshRelayQueueStats,
    retryMessage,
    retryIncomingFileDownload,
    cancelFileTransfer,
    importOfflineEncryptedFile,
    receivePaste,
    setView,
    toast,
  } = useStore();

  const [filter, setFilter] = useState<TransferFilter>("all");
  const [probeState, setProbeState] = useState<{
    key: string;
    map: Record<string, AttachmentProbeResult>;
  }>({ key: "", map: {} });
  const [refreshTick, setRefreshTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);
  const [busyItemId, setBusyItemId] = useState<string | null>(null);
  const [confirmClearMsgId, setConfirmClearMsgId] = useState<string | null>(null);

  // 离线导入 / 补片面板状态
  const [importOpen, setImportOpen] = useState(false);
  const [importContactId, setImportContactId] = useState<string>("");
  const [pasteDraft, setPasteDraft] = useState("");
  const [importing, setImporting] = useState(false);
  const [importFeedback, setImportFeedback] = useState<{ tone: "ok" | "warn" | "danger"; text: string } | null>(null);
  const [pasteTargetHint, setPasteTargetHint] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const pasteInputRef = useRef<HTMLTextAreaElement>(null);

  const storageIds = useMemo(
    () => collectTransferStorageIds(messages, fileTransfers),
    [messages, fileTransfers],
  );
  const slotKey = storageIds.join(",");
  const terminalKey = useMemo(
    () => buildTerminalTransferKey(storageIds, fileTransfers),
    [storageIds, fileTransfers],
  );
  const probeKey = `${slotKey}#${terminalKey}#${refreshTick}`;

  useEffect(() => {
    if (!active) return;
    if (storageIds.length === 0) {
      setProbeState({ key: probeKey, map: {} });
      return;
    }
    let alive = true;
    const key = probeKey;
    void probeAttachmentSlots(storageIds, (sid) => tauri.attachmentInfo(sid)).then((map) => {
      if (!alive) return;
      setProbeState({ key, map });
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, probeKey]);

  const probeReady = storageIds.length === 0 || probeState.key === probeKey;
  const effectiveProbeMap = useMemo<Record<string, AttachmentProbeResult>>(
    () => (storageIds.length === 0 ? {} : probeState.key === probeKey ? probeState.map : {}),
    [storageIds.length, probeState, probeKey],
  );

  const summary = useMemo(
    () =>
      buildTransferCenterSummary({
        messages,
        partials,
        fileTransfers,
        contacts,
        groups,
        probeMap: effectiveProbeMap,
        probeReady,
        relayStatus,
      }),
    [messages, partials, fileTransfers, contacts, groups, effectiveProbeMap, probeReady, relayStatus],
  );

  const visibleItems = useMemo(
    () => (filter === "all" ? summary.items : summary.items.filter((item) => item.category === filter)),
    [summary.items, filter],
  );

  const queueLine = formatRelayQueueSummary(relayQueueStats);

  const handleRefreshAll = useCallback(async () => {
    if (refreshing) return;
    setRefreshing(true);
    setRefreshTick((n) => n + 1);
    try {
      if (relayStatus === "online" && typeof refreshRelayQueueStats === "function") {
        await refreshRelayQueueStats();
      }
    } catch (e) {
      toast?.(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setRefreshing(false);
    }
  }, [refreshing, relayStatus, refreshRelayQueueStats, toast]);

  const openPasteForPartial = useCallback((item: TransferItem) => {
    setImportOpen(true);
    setImportFeedback(null);
    setImportContactId(
      item.partial && item.partial.contextContactId !== null
        ? String(item.partial.contextContactId)
        : "",
    );
    setPasteTargetHint(
      item.partial
        ? `${item.partial.msgId}${item.missingSummary ? `（${item.missingSummary}）` : ""}`
        : null,
    );
    requestAnimationFrame(() => pasteInputRef.current?.focus());
  }, []);

  const handlePasteSubmit = async () => {
    if (!pasteDraft.trim() || importing || typeof receivePaste !== "function") return;
    setImporting(true);
    setImportFeedback(null);
    const targetId = importContactId ? Number(importContactId) : null;
    try {
      const report = await receivePaste(pasteDraft, targetId);
      if (report.errors.length > 0 && report.addedCount === 0 && report.progress.length === 0) {
        setImportFeedback({ tone: "danger", text: report.errors[0] });
      } else if (report.addedCount > 0) {
        setPasteDraft("");
        setPasteTargetHint(null);
        setImportFeedback({
          tone: "ok",
          text: `已导入 ${report.addedCount} 条消息${report.duplicates > 0 ? `（跳过重复 ${report.duplicates} 条）` : ""}。`,
        });
      } else if (report.progress.length > 0) {
        const p = report.progress[0];
        const missingText =
          p.missing.length > 0 ? `，仍缺第 ${p.missing.slice(0, 12).join("、")}${p.missing.length > 12 ? "…" : ""} 块` : "";
        setImportFeedback({
          tone: "warn",
          text: `已合并分片 ${p.msgId}（${p.have}/${p.total} 块${missingText}）。`,
        });
        setPasteDraft("");
      } else if (report.completedFile) {
        setImportFeedback({ tone: "ok", text: "该加密文件在本机已完整校验存在。" });
        setPasteDraft("");
      } else if (report.duplicates > 0) {
        setImportFeedback({ tone: "warn", text: `内容已存在（重复 ${report.duplicates} 条），未重复写入。` });
      } else if (report.noBlocks) {
        setImportFeedback({ tone: "warn", text: "未识别到有效的密鸽密文块，请确认粘贴了完整信封。" });
      } else {
        setImportFeedback({ tone: "warn", text: "已处理输入，未产生新消息。" });
      }
    } catch (e) {
      setImportFeedback({ tone: "danger", text: String(e).replace(/^Error:\s*/, "") });
    } finally {
      setImporting(false);
    }
  };

  const handleFilePick = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || importing || typeof importOfflineEncryptedFile !== "function") return;
    setImporting(true);
    setImportFeedback(null);
    const targetId = importContactId ? Number(importContactId) : null;
    try {
      await importOfflineEncryptedFile(file, targetId);
      setImportFeedback({ tone: "ok", text: `已导入离线加密文件：${file.name}` });
      setRefreshTick((n) => n + 1);
    } catch (e) {
      setImportFeedback({ tone: "danger", text: String(e).replace(/^Error:\s*/, "") });
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="tc-root" data-testid="transfer-center">
      <div className="tc-toolbar">
        <div className="tc-filters" role="group" aria-label="传输任务筛选">
          {FILTER_LABELS.map((f) => (
            <button
              key={f.id}
              type="button"
              className="tc-filter-btn"
              aria-pressed={filter === f.id}
              data-testid={`tc-filter-${f.id}`}
              onClick={() => setFilter(f.id)}
            >
              <span>{f.label}</span>
              <span className="tc-filter-count">{summary.counts[f.id]}</span>
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
            aria-expanded={importOpen}
            data-testid="tc-toggle-import-btn"
            onClick={() => {
              setImportOpen((v) => !v);
              setImportFeedback(null);
            }}
          >
            <Icon name="upload" size={13} />
            离线导入 / 补片
          </button>
          <button
            type="button"
            className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
            disabled={refreshing}
            data-testid="tc-refresh-btn"
            onClick={() => void handleRefreshAll()}
          >
            {refreshing ? <Spinner /> : <Icon name="refresh" size={13} />}
            刷新状态
          </button>
        </div>
      </div>

      <div className="tc-relay-bar" data-testid="tc-relay-queue-bar">
        <span>
          {relayStatus !== "online"
            ? "未连接私人中继 · 仅展示本机已知状态，无法获取服务端实时离线队列"
            : queueLine
              ? `${queueLine}${relayQueueStatsUpdatedAt ? ` · 更新于 ${shortTime(relayQueueStatsUpdatedAt)}` : ""}`
              : "私人中继在线 · 尚未拉取服务端离线队列统计"}
        </span>
        {!probeReady && storageIds.length > 0 && (
          <span data-testid="tc-probing-indicator">正在核对本机原件…</span>
        )}
      </div>

      {importOpen && (
        <div className="tc-import-panel" data-testid="tc-import-panel">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[0.8125rem] font-semibold text-ink">导入离线密文或 .pigeon-file 文件</span>
            <button
              type="button"
              className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
              disabled={importing || typeof importOfflineEncryptedFile !== "function"}
              onClick={() => fileInputRef.current?.click()}
            >
              <Icon name="file" size={13} />
              选择离线加密文件
            </button>
            <input
              ref={fileInputRef}
              type="file"
              hidden
              aria-label="选择离线加密文件"
              accept=".pigeon-file,.json,.txt"
              onChange={(e) => void handleFilePick(e)}
            />
          </div>
          {pasteTargetHint && (
            <p className="text-xs text-clay" data-testid="tc-paste-target-hint">
              当前目标分片：{pasteTargetHint}
            </p>
          )}
          <div className="flex flex-wrap items-end gap-2">
            <Field label="归属会话（可选）">
              <select
                className={inputCls + " min-h-8 w-44 py-1 text-xs"}
                value={importContactId}
                disabled={importing}
                onChange={(e) => setImportContactId(e.target.value)}
              >
                <option value="">自动识别</option>
                {contacts.map((c) => (
                  <option key={c.id} value={String(c.id)}>{c.name}</option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="粘贴密文块（支持补齐缺失分片）">
            <textarea
              ref={pasteInputRef}
              className={inputCls + " h-24 resize-y font-mono text-xs"}
              spellCheck={false}
              disabled={importing}
              value={pasteDraft}
              onChange={(e) => {
                setPasteDraft(e.target.value);
                setImportFeedback(null);
              }}
              placeholder="在此粘贴 -----BEGIN PIGEON MESSAGE----- … 密文块"
            />
          </Field>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
              disabled={importing || !pasteDraft.trim() || typeof receivePaste !== "function"}
              onClick={() => void handlePasteSubmit()}
            >
              {importing && <Spinner />}
              {importing ? "处理中…" : "识别并导入"}
            </button>
            <button
              type="button"
              className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
              disabled={importing}
              onClick={() => {
                setImportOpen(false);
                setPasteTargetHint(null);
              }}
            >
              收起面板
            </button>
          </div>
          {importFeedback && (
            <p
              role={importFeedback.tone === "danger" ? "alert" : "status"}
              className={
                importFeedback.tone === "danger"
                  ? "text-xs text-danger"
                  : importFeedback.tone === "ok"
                    ? "text-xs text-safe"
                    : "text-xs text-clay"
              }
              data-testid="tc-import-feedback"
            >
              {importFeedback.text}
            </p>
          )}
        </div>
      )}

      {summary.checkingAttachmentCount > 0 && (filter === "all" || filter === "pending_import") && (
        <p className="text-xs text-muted tabular-nums" data-testid="tc-checking-pending-note">
          正在核对 {summary.checkingAttachmentCount} 条附件的本机原件状态，完成前不将其误判为待导入。
        </p>
      )}

      {visibleItems.length === 0 ? (
        <div className="tc-empty" data-testid="tc-empty">
          {filter === "all"
            ? !probeReady && storageIds.length > 0
              ? "正在核对本机附件原件与传输任务…"
              : "当前没有排队中、待导入、待补分片或可重试任务。"
            : "当前筛选下没有待处理任务。"}
        </div>
      ) : (
        <ul className="tc-list" aria-label="离线与传输任务列表">
          {visibleItems.map((item) => {
            const isBusy = busyItemId === item.id;
            return (
              <li
                key={item.id}
                className="tc-item"
                data-testid={`tc-item-${item.category}`}
              >
                <div className="tc-item-head">
                  <span className="tc-badge" data-tone={item.statusTone}>{item.statusLabel}</span>
                  <span className="tc-badge" data-tone={ORIGINAL_TONE[item.originalState]} data-testid="tc-original-badge">
                    {item.originalLabel}
                  </span>
                  <span className="tc-item-title">{item.title}</span>
                </div>
                <div className="tc-item-meta">
                  <span>{item.contextLabel}</span>
                  {item.createdAt > 0 && (
                    <>
                      <span>·</span>
                      <span>{shortTime(item.createdAt)}</span>
                    </>
                  )}
                  {item.detailMeta && (
                    <>
                      <span>·</span>
                      <span>{item.detailMeta}</span>
                    </>
                  )}
                </div>
                {item.missingSummary && (
                  <div className="tc-item-missing" data-testid="tc-missing-summary">
                    {item.missingSummary}
                  </div>
                )}
                <div className="tc-item-next">下一步：{item.nextStep}</div>
                <div className="tc-item-actions">
                  {item.canRetryMessage && item.message && typeof retryMessage === "function" && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
                      disabled={isBusy}
                      onClick={async () => {
                        setBusyItemId(item.id);
                        try {
                          await retryMessage(item.message!);
                        } catch (e) {
                          toast?.(String(e).replace(/^Error:\s*/, ""), "error");
                        } finally {
                          setBusyItemId(null);
                        }
                      }}
                    >
                      {isBusy ? <Spinner /> : <Icon name="refresh" size={12} />}
                      重试发送
                    </button>
                  )}
                  {item.canRetryDownload && item.storageId && typeof retryIncomingFileDownload === "function" && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
                      disabled={isBusy || relayStatus !== "online"}
                      onClick={async () => {
                        setBusyItemId(item.id);
                        try {
                          await retryIncomingFileDownload(item.storageId!);
                        } catch (e) {
                          toast?.(String(e).replace(/^Error:\s*/, ""), "error");
                        } finally {
                          setBusyItemId(null);
                        }
                      }}
                    >
                      {isBusy ? <Spinner /> : <Icon name="download" size={12} />}
                      重试下载
                    </button>
                  )}
                  {item.canCancelTransfer && item.storageId && typeof cancelFileTransfer === "function" && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs text-clay"}
                      onClick={() => cancelFileTransfer(item.storageId!)}
                    >
                      取消传输
                    </button>
                  )}
                  {item.canOpenPasteForPartial && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
                      onClick={() => openPasteForPartial(item)}
                    >
                      <Icon name="paste" size={12} />
                      去补片
                    </button>
                  )}
                  {item.canClearPartial && item.partial && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs text-danger hover:bg-blush"}
                      onClick={() => setConfirmClearMsgId(item.partial!.msgId)}
                    >
                      放弃分片
                    </button>
                  )}
                  {item.navTarget && typeof setView === "function" && (
                    <button
                      type="button"
                      className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
                      onClick={() => setView(item.navTarget!)}
                    >
                      打开会话
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {confirmClearMsgId && (
        <DiscardPartialDialog msgId={confirmClearMsgId} onClose={() => setConfirmClearMsgId(null)} />
      )}
    </div>
  );
}
