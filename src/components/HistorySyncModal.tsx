// App 级多端加密历史同步弹窗（响应端审批/发送进度 + 请求端等待/接收进度 + 记录与附件原件分类统计）
import React, { useEffect, useMemo, useState } from "react";
import { tauri } from "../lib/db";
import { formatFileSize } from "../lib/fileTransfer";
import {
  buildHistorySyncSummary,
  extractAttachmentRefsFromMessages,
  probeAttachmentSlots,
  type AttachmentProbeResult,
  type OutgoingHistorySyncWithStats,
} from "../lib/migrationChecklist";
import { useStore } from "../lib/store";
import { Icon, Modal, primaryBtnCls, secondaryBtnCls } from "./common";

function formatCountdown(expiresAt: number, nowMs: number): string {
  const remainSec = Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  const mins = Math.floor(remainSec / 60);
  const secs = remainSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function ProgressBar({ current, total, label }: { current: number; total: number; label: string }) {
  const safeTotal = Math.max(1, total);
  const pct = total === 0 ? 100 : Math.min(100, Math.max(0, Math.round((current / safeTotal) * 100)));
  return (
    <div className="space-y-1.5">
      <div
        className="h-2 w-full overflow-hidden rounded-full bg-linen ring-1 ring-line"
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
      >
        <div
          className="h-full rounded-full bg-clay transition-[width] duration-200"
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="flex items-center justify-between text-[0.75rem] text-muted">
        <span>{label}</span>
        <span className="font-mono">{total === 0 ? "0 / 0 · 100%" : `${current} / ${total} · ${pct}%`}</span>
      </div>
    </div>
  );
}

function formatOmissionSummary(s: {
  omittedContacts?: number;
  omittedGroups?: number;
  omittedMessages?: number;
  truncatedByBatchCap?: boolean;
}): string | null {
  const parts: string[] = [];
  if (s.omittedContacts && s.omittedContacts > 0) parts.push(`联系人 ${s.omittedContacts} 项`);
  if (s.omittedGroups && s.omittedGroups > 0) parts.push(`群组 ${s.omittedGroups} 个`);
  if (s.omittedMessages && s.omittedMessages > 0) parts.push(`消息 ${s.omittedMessages} 条`);
  if (parts.length === 0 && !s.truncatedByBatchCap) return null;
  const base = parts.length > 0 ? `因超出单条限制、格式不支持或批次上限，未包含：${parts.join("、")}` : "已达到最大批次上限，部分较新记录未能包含";
  return s.truncatedByBatchCap && parts.length > 0 ? `${base}（已触发最大批次上限截断）` : base;
}

function isOfflineSyncError(err: string | null | undefined): boolean {
  if (!err) return false;
  return /离线|已移除|unknown_device|超时/i.test(err);
}

export default function HistorySyncModal() {
  const {
    incomingHistorySync,
    outgoingHistorySync,
    incomingAttachmentFetch = null,
    outgoingAttachmentFetch = null,
    messages = {},
    fileTransfers = {},
    approveHistorySync,
    rejectHistorySync,
    cancelHistorySync,
    dismissHistorySyncModal,
    requestAttachmentFetch,
    approveAttachmentFetch,
    rejectAttachmentFetch,
    cancelAttachmentFetch,
    dismissAttachmentFetchModal,
  } = useStore();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  const [probeState, setProbeState] = useState<{
    key: string;
    map: Record<string, AttachmentProbeResult>;
  }>({ key: "", map: {} });

  const needsTick =
    incomingHistorySync?.phase === "awaiting_approval" ||
    outgoingHistorySync?.phase === "awaiting_approval" ||
    incomingAttachmentFetch?.phase === "awaiting_approval" ||
    outgoingAttachmentFetch?.phase === "awaiting_approval";

  useEffect(() => {
    if (!needsTick) return;
    setNowMs(Date.now());
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, [needsTick]);

  const outStats = outgoingHistorySync as OutgoingHistorySyncWithStats | null;
  const outDone = outStats?.phase === "done";
  const outSyncedIds = outDone && Array.isArray(outStats?.syncedMessageIds)
    ? outStats.syncedMessageIds
    : null;
  const outSessionId = outStats?.sessionId ?? "";

  const outExtracted = useMemo(() => {
    if (!outDone || !outSyncedIds) return null;
    return extractAttachmentRefsFromMessages(messages, {
      restrictToMessageIds: outSyncedIds,
    });
  }, [outDone, outSyncedIds, messages]);

  const outProbeKey = outExtracted
    ? `${outSessionId}:${outExtracted.uniqueStorageIds.map((sid) => sid + "/" + (fileTransfers[sid]?.status ?? "")).join(",")}`
    : "";

  useEffect(() => {
    if (!outExtracted || outExtracted.uniqueStorageIds.length === 0) return;
    let alive = true;
    const key = outProbeKey;
    void probeAttachmentSlots(outExtracted.uniqueStorageIds, (sid) => tauri.attachmentInfo(sid)).then(
      (map) => {
        if (!alive) return;
        setProbeState({ key, map });
      },
    );
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [outProbeKey]);

  const effectiveProbeMap = useMemo<Record<string, AttachmentProbeResult>>(() => {
    if (!outExtracted || outExtracted.uniqueStorageIds.length === 0) return {};
    return probeState.key === outProbeKey ? probeState.map : {};
  }, [outExtracted, outProbeKey, probeState]);

  const outChecking = Boolean(
    outExtracted &&
      outExtracted.uniqueStorageIds.length > 0 &&
      probeState.key !== outProbeKey,
  );

  const outSummary = useMemo(() => {
    if (!outStats || !outDone) return null;
    return buildHistorySyncSummary(outStats, messages, fileTransfers, effectiveProbeMap);
  }, [outStats, outDone, messages, fileTransfers, effectiveProbeMap]);

  // 优先展示响应端审批弹窗（如有并行会话，确保不遮挡用户确认）
  if (incomingHistorySync) {
    const s = incomingHistorySync;
    const isTerminal = s.phase === "done" || s.phase === "rejected" || s.phase === "cancelled" || s.phase === "error";
    const title =
      s.phase === "awaiting_approval"
        ? "收到历史记录同步请求"
        : s.phase === "sending"
          ? "正在同步历史记录"
          : s.phase === "done"
            ? "历史记录已发送"
            : s.phase === "rejected"
              ? "已拒绝同步请求"
              : s.phase === "cancelled"
                ? "同步已取消"
                : "同步失败";

    return (
      <Modal
        title={title}
        width={460}
        dismissible={isTerminal}
        ignoreGlobalSuspend
        onClose={() => {
          if (isTerminal) dismissHistorySyncModal("responder", s.sessionId);
        }}
      >
        <div className="space-y-4 tabular-nums [overflow-wrap:anywhere]">
          <div className="rounded-xl bg-linen p-3.5 text-[0.8125rem] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">请求设备：{s.requesterName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[0.75rem] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <dl className="mt-2 space-y-1 text-[0.75rem] text-muted" data-testid="history-sync-scope-responder">
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">身份密钥：</dt>
                <dd>不包含（本机私钥保留在当前设备）</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">聊天记录：</dt>
                <dd>
                  联系人 {s.totalContacts} · 私人中继群 {s.totalGroups} · 消息 {s.totalMessages} 条（不含独立房间 pigeon-room 消息）
                </dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">附件原件：</dt>
                <dd>不含原件（仅同步占位信息，新设备将显示为仅占位待补）</dd>
              </div>
            </dl>
            <p className="mt-1.5 text-[0.6875rem] text-muted">
              经端到端加密通道定向发送，中继收到确认后立即删除分片。
            </p>
            {formatOmissionSummary(s) && (
              <p
                className="mt-1.5 rounded-lg bg-peach px-2.5 py-1.5 text-[0.75rem] text-clay"
                data-testid="history-omission-warning-responder"
              >
                {formatOmissionSummary(s)}
              </p>
            )}
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[0.75rem] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[1.75rem] font-bold tracking-[0.18em] text-ink"
              data-testid="history-pair-code-responder"
            >
              {s.pairCode}
            </div>
            <div className="mt-1 text-[0.6875rem] text-muted">
              请确认新设备上显示的 6 位验证码与上方完全一致
            </div>
          </div>

          {s.phase === "sending" && (
            <ProgressBar
              current={s.sentBatches}
              total={s.totalBatches}
              label={`已发送 ${s.sentBatches} / ${s.totalBatches} 批`}
            />
          )}

          {s.phase === "done" && (
            <div className="space-y-2">
              <p className="flex items-center gap-1.5 rounded-lg bg-sage px-3 py-2 text-[0.8125rem] text-safe">
                <Icon name="check" size={15} />
                {s.deliveryState === "receiver_confirmed"
                  ? `对方新设备已确认接收完成（共 ${s.totalBatches} 批，${s.totalContacts} 位联系人，${s.totalGroups} 个群，${s.totalMessages} 条消息；不含附件原件）。`
                  : `完成通知已由中继接收（共 ${s.totalBatches} 批，${s.totalContacts} 位联系人，${s.totalGroups} 个群，${s.totalMessages} 条消息；不含附件原件），等待对方新设备最终确认。`}
              </p>
              {formatOmissionSummary(s) && (
                <p
                  className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay"
                  data-testid="history-omission-done-responder"
                >
                  {formatOmissionSummary(s)}
                </p>
              )}
            </div>
          )}

          {s.phase === "error" && s.error && (
            <p role="alert" className="error">{s.error}</p>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            {s.phase === "awaiting_approval" && (
              <>
                <button
                  type="button"
                  className={secondaryBtnCls}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await rejectHistorySync("denied", s.sessionId);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  拒绝
                </button>
                <button
                  type="button"
                  className={primaryBtnCls}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await approveHistorySync(s.sessionId);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <Icon name="shield" size={15} />
                  允许同步
                </button>
              </>
            )}
            {s.phase === "sending" && (
              <button
                type="button"
                className={secondaryBtnCls + " text-danger"}
                onClick={() => void cancelHistorySync("responder", s.sessionId)}
              >
                取消同步
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissHistorySyncModal("responder", s.sessionId)}
              >
                关闭
              </button>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  if (outgoingHistorySync) {
    const s = outgoingHistorySync;
    const isTerminal = s.phase === "done" || s.phase === "rejected" || s.phase === "cancelled" || s.phase === "error";
    const title =
      s.phase === "awaiting_approval"
        ? "等待对方设备确认"
        : s.phase === "receiving"
          ? "正在接收历史记录"
          : s.phase === "done"
            ? "历史记录同步完成"
            : s.phase === "rejected"
              ? "同步请求未获通过"
              : s.phase === "cancelled"
                ? "已取消历史同步"
                : "历史同步失败";

    return (
      <Modal
        title={title}
        width={480}
        dismissible={isTerminal}
        ignoreGlobalSuspend
        onClose={() => {
          if (isTerminal) dismissHistorySyncModal("requester", s.sessionId);
        }}
      >
        <div className="space-y-4 tabular-nums [overflow-wrap:anywhere]">
          <div className="rounded-xl bg-linen p-3.5 text-[0.8125rem] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">目标设备：{s.targetDeviceName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[0.75rem] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <p className="mt-1.5 text-[0.75rem] text-muted">
              {s.phase === "awaiting_approval"
                ? "请在旧设备上核对这 6 位验证码并选择「允许同步」。"
                : s.phase === "done"
                  ? "本次同步已完成；下方分别列出导入记录数与附件原件本机状态（历史同步不含附件原件）。"
                  : "端到端加密传输中，仅在本机落库完成后向中继确认并删除批次。"}
            </p>
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[0.75rem] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[1.75rem] font-bold tracking-[0.18em] text-ink"
              data-testid="history-pair-code-requester"
            >
              {s.pairCode}
            </div>
          </div>

          {s.phase === "receiving" && (
            <div className="space-y-2">
              <ProgressBar
                current={s.receivedBatches}
                total={s.totalBatches}
                label={`已接收 ${s.receivedBatches} / ${s.totalBatches} 批`}
              />
              <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,5rem),1fr))] gap-2 rounded-lg bg-linen px-3 py-2 text-center text-[0.75rem] text-body ring-1 ring-line">
                <div>
                  <div className="font-mono text-[0.875rem] font-semibold text-ink">{s.importedContacts}</div>
                  <div className="text-muted">导入联系人</div>
                </div>
                <div>
                  <div className="font-mono text-[0.875rem] font-semibold text-ink">{s.importedGroups}</div>
                  <div className="text-muted">导入群组</div>
                </div>
                <div>
                  <div className="font-mono text-[0.875rem] font-semibold text-ink">{s.importedMessages}</div>
                  <div className="text-muted">导入消息</div>
                </div>
              </div>
              {(s.skippedContacts > 0 || s.skippedMessages > 0) && (
                <p className="text-[0.75rem] text-muted">
                  已跳过/去重：联系人 {s.skippedContacts} 项，消息 {s.skippedMessages} 条。
                </p>
              )}
              {formatOmissionSummary(s) && (
                <p
                  className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay"
                  data-testid="history-omission-requester"
                >
                  发送端快照存在未包含记录：{formatOmissionSummary(s)}
                </p>
              )}
            </div>
          )}

          {s.phase === "done" && outSummary && (
            <div className="space-y-2.5">
              <ProgressBar
                current={s.receivedBatches}
                total={s.totalBatches}
                label={`已接收 ${s.receivedBatches} / ${s.totalBatches} 批`}
              />
              <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,4rem),1fr))] gap-1.5 rounded-lg bg-linen px-2.5 py-2.5 text-center text-[0.6875rem] text-body ring-1 ring-line">
                <div>
                  <div
                    className="font-mono text-[0.9375rem] font-semibold text-ink tabular-nums"
                    data-testid="history-sync-stat-records"
                  >
                    {outSummary.recordCount}
                  </div>
                  <div className="text-muted">记录</div>
                </div>
                <div>
                  <div
                    className="font-mono text-[0.9375rem] font-semibold text-safe tabular-nums"
                    data-testid="history-sync-stat-saved"
                  >
                    {outChecking || outSummary.attachments.unavailable ? "—" : outSummary.attachments.saved}
                  </div>
                  <div className="text-muted">原件已保存</div>
                </div>
                <div>
                  <div
                    className="font-mono text-[0.9375rem] font-semibold text-clay tabular-nums"
                    data-testid="history-sync-stat-pending"
                  >
                    {outChecking || outSummary.attachments.unavailable ? "—" : outSummary.attachments.placeholderPending}
                  </div>
                  <div className="text-muted">仅占位待补</div>
                </div>
                <div>
                  <div
                    className="font-mono text-[0.9375rem] font-semibold text-danger tabular-nums"
                    data-testid="history-sync-stat-failed"
                  >
                    {outChecking || (outSummary.attachments.unavailable && !outSummary.hasFailedBreakdown)
                      ? "—"
                      : outSummary.attachments.unavailable
                        ? outSummary.recordFailed
                        : outSummary.totalFailed}
                  </div>
                  <div className="text-muted">失败</div>
                </div>
                <div>
                  <div
                    className="font-mono text-[0.9375rem] font-semibold text-muted tabular-nums"
                    data-testid="history-sync-stat-skipped"
                  >
                    {outChecking
                      ? "—"
                      : outSummary.attachments.unavailable
                        ? outSummary.recordPureSkipped
                        : outSummary.totalPureSkipped}
                  </div>
                  <div className="text-muted">跳过</div>
                </div>
              </div>

              <div className="space-y-1 text-[0.75rem] leading-5 text-muted">
                <p data-testid="history-sync-stats-line" className="tabular-nums">
                  联系人 {outSummary.importedContacts} · 群组 {outSummary.importedGroups} · 消息 {outSummary.recordCount}
                  {outChecking
                    ? " · 正在核对本机附件原件…"
                    : outSummary.attachments.unavailable
                      ? " · 附件原件明细暂不可用"
                      : ` · ${outSummary.recordCount} 记录 · ${outSummary.attachments.saved} 已保存 · ${outSummary.attachments.placeholderPending} 待补 · ${outSummary.totalFailed} 失败 · ${outSummary.totalPureSkipped} 跳过`}
                </p>
                {!outChecking && !outSummary.attachments.unavailable && (outSummary.recordFailed > 0 || outSummary.attachments.failed > 0 || outSummary.recordPureSkipped > 0 || outSummary.attachments.skipped > 0) && (
                  <p className="tabular-nums" data-testid="history-sync-breakdown-line">
                    明细：记录失败 {outSummary.recordFailed}（联系人 {outSummary.failedContacts} · 群组 {outSummary.failedGroups} · 消息 {outSummary.failedMessages}），记录去重/跳过 {outSummary.recordPureSkipped}（联系人 {outSummary.pureSkippedContacts} · 群组 {outSummary.pureSkippedGroups} · 消息 {outSummary.pureSkippedMessages}
                    {outSummary.skippedIncompatibleMessages > 0
                      ? `，含 ${outSummary.skippedIncompatibleMessages} 条旧版来源不明未确认记录`
                      : ""}
                    ），原件失败 {outSummary.attachments.failed}，原件跳过 {outSummary.attachments.skipped}。
                  </p>
                )}
                {outSummary.skippedIncompatibleMessages > 0 && (
                  <p
                    className="rounded-lg bg-peach px-3 py-2 text-clay tabular-nums"
                    data-testid="history-sync-skipped-incompatible"
                  >
                    接收端已安全跳过 {outSummary.skippedIncompatibleMessages} 条旧版来源不明的未确认消息（未猜测为中继，也未伪装为已送达）
                    {outSummary.recordFailed > 0
                      ? `；另有 ${outSummary.recordFailed} 条记录导入失败，请查看上方明细。`
                      : "，其余合法记录已完整导入。"}
                  </p>
                )}
                {!outSummary.hasFailedBreakdown && (outSummary.rawSkippedContacts > 0 || outSummary.rawSkippedGroups > 0 || outSummary.rawSkippedMessages > 0) && (
                  <p data-testid="history-sync-failed-unseparated">
                    注：当前同步结果未单独拆出失败计数，被拒绝或无法匹配的记录已合并计入跳过。
                  </p>
                )}
                {outSummary.attachments.unavailable && (
                  <p
                    className="rounded-lg bg-peach px-3 py-2 text-clay"
                    data-testid="history-sync-attachments-unavailable"
                  >
                    当前同步结果未提供本次导入的消息明细，暂无法核对附件原件状态；可前往「设置 → 设备与多端同步」查看本机现有附件。
                  </p>
                )}
                {!outSummary.attachments.unavailable && outSummary.attachments.missingMessageCount > 0 && (
                  <p
                    className="rounded-lg bg-peach px-3 py-2 text-clay"
                    data-testid="history-sync-missing-messages"
                  >
                    有 {outSummary.attachments.missingMessageCount} 条本次导入记录尚未载入当前列表，对应附件原件状态未计入上述统计。
                  </p>
                )}
                {!outChecking && !outSummary.attachments.unavailable && outSummary.attachments.placeholderPending > 0 && (
                  <p
                    className="rounded-lg bg-peach px-3 py-2 text-clay"
                    data-testid="history-sync-placeholder-hint"
                  >
                    占位附件不含原件。对于不超过 16 MiB 的可取回附件，可在聊天卡片发起请求，等旧设备上线并批准后接收。其他文件请在旧设备保存后另行传输。
                  </p>
                )}
              </div>

              {formatOmissionSummary(s) && (
                <p
                  className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay"
                  data-testid="history-omission-requester"
                >
                  发送端快照存在未包含记录：{formatOmissionSummary(s)}
                </p>
              )}
            </div>
          )}

          {(s.phase === "error" || s.phase === "rejected" || s.phase === "cancelled") && s.error && (
            <div className="space-y-1.5">
              <p role="alert" className="error">{s.error}</p>
              {s.phase === "error" && isOfflineSyncError(s.error) && (
                <p className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay" data-testid="history-offline-tip">
                  旧设备离线时无法拉取历史记录。请确认旧设备已打开密鸽并连接同一私人中继后重试。
                </p>
              )}
            </div>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            {s.phase === "awaiting_approval" && (
              <button
                type="button"
                className={secondaryBtnCls}
                onClick={() => void cancelHistorySync("requester", s.sessionId)}
              >
                取消
              </button>
            )}
            {s.phase === "receiving" && (
              <button
                type="button"
                className={secondaryBtnCls + " text-danger"}
                onClick={() => void cancelHistorySync("requester", s.sessionId)}
              >
                取消同步
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissHistorySyncModal("requester", s.sessionId)}
              >
                完成
              </button>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  if (incomingAttachmentFetch) {
    const s = incomingAttachmentFetch;
    const isTerminal = s.phase === "done" || s.phase === "rejected" || s.phase === "cancelled" || s.phase === "error";
    const title =
      s.phase === "awaiting_approval"
        ? "收到附件取回请求"
        : s.phase === "sending"
          ? "正在发送附件原件"
          : s.phase === "done"
            ? "附件原件已发送"
            : s.phase === "rejected"
              ? "已拒绝附件取回"
              : s.phase === "cancelled"
                ? "附件发送已取消"
                : "附件发送失败";

    return (
      <Modal
        title={title}
        width={460}
        dismissible={isTerminal}
        ignoreGlobalSuspend
        onClose={() => {
          if (isTerminal) dismissAttachmentFetchModal?.("responder", s.sessionId);
        }}
      >
        <div className="space-y-4 tabular-nums [overflow-wrap:anywhere]">
          <div className="rounded-xl bg-linen p-3.5 text-[0.8125rem] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">请求设备：{s.requesterName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[0.75rem] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <dl className="mt-2 space-y-1 text-[0.75rem] text-muted" data-testid="att-fetch-scope-responder">
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">所属会话：</dt>
                <dd>{s.conversationLabel}</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">文件名：</dt>
                <dd className="break-all text-ink">{s.fileName}</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">大小与分片：</dt>
                <dd className="font-mono tabular-nums">{formatFileSize(s.size)} · {s.totalChunks} 片</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">SHA-256：</dt>
                <dd className="min-w-0 font-mono break-all">{s.sha256}</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">发送范围：</dt>
                <dd>仅此单个附件原件（不含其他文件或私钥）</dd>
              </div>
            </dl>
            <p className="mt-1.5 text-[0.6875rem] text-muted">
              经端到端加密通道定向单播，逐片确认落盘，中继不永久留存原件。
            </p>
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[0.75rem] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[1.75rem] font-bold tracking-[0.18em] text-ink"
              data-testid="att-fetch-pair-code-responder"
            >
              {s.pairCode}
            </div>
            <div className="mt-1 text-[0.6875rem] text-muted">
              请确认新设备上显示的 6 位验证码、文件名与校验值与上方完全一致
            </div>
          </div>

          {s.phase === "sending" && (
            <ProgressBar
              current={s.sentChunks}
              total={s.totalChunks}
              label={`已发送 ${s.sentChunks} / ${s.totalChunks} 片`}
            />
          )}

          {s.phase === "done" && (
            <p role="status" className="rounded-lg bg-sage/15 px-3 py-2 text-[0.75rem] text-ink" data-testid="att-fetch-done-responder">
              {s.deliveryState === "receiver_confirmed"
                ? "新设备已确认收齐分片并通过完整性校验落盘。"
                : "完成帧已由中继接收，等待新设备完成本地落盘与完整性校验确认。"}
            </p>
          )}

          {(s.phase === "error" || s.phase === "rejected" || s.phase === "cancelled") && s.error && (
            <p role="alert" className="error" data-testid="att-fetch-error-responder">{s.error}</p>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            {s.phase === "awaiting_approval" && (
              <>
                <button
                  type="button"
                  className={secondaryBtnCls}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await rejectAttachmentFetch?.("denied", s.sessionId);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  拒绝
                </button>
                <button
                  type="button"
                  className={primaryBtnCls}
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await approveAttachmentFetch?.(s.sessionId);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  <Icon name="shield" size={15} />
                  允许发送
                </button>
              </>
            )}
            {s.phase === "sending" && (
              <button
                type="button"
                className={secondaryBtnCls + " text-danger"}
                onClick={() => void cancelAttachmentFetch?.("responder", s.sessionId)}
              >
                取消发送
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissAttachmentFetchModal?.("responder", s.sessionId)}
              >
                关闭
              </button>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  if (outgoingAttachmentFetch) {
    const s = outgoingAttachmentFetch;
    const isTerminal = s.phase === "done" || s.phase === "rejected" || s.phase === "cancelled" || s.phase === "error";
    const canRetry =
      isTerminal &&
      s.phase !== "done" &&
      s.rejectReason !== "too_large" &&
      Boolean(requestAttachmentFetch);
    const title =
      s.phase === "awaiting_approval"
        ? "等待旧设备确认发送附件"
        : s.phase === "receiving"
          ? "正在取回附件原件"
          : s.phase === "verifying"
            ? "正在校验附件完整性"
            : s.phase === "done"
              ? "附件已校验并保存"
              : s.phase === "rejected"
                ? "附件取回被拒绝"
                : s.phase === "cancelled"
                  ? "附件取回已取消"
                  : "附件取回失败";

    return (
      <Modal
        title={title}
        width={460}
        dismissible={isTerminal}
        ignoreGlobalSuspend
        onClose={() => {
          if (isTerminal) dismissAttachmentFetchModal?.("requester", s.sessionId);
        }}
      >
        <div className="space-y-4 tabular-nums [overflow-wrap:anywhere]">
          <div className="rounded-xl bg-linen p-3.5 text-[0.8125rem] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">目标设备：{s.targetDeviceName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[0.75rem] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <dl className="mt-2 space-y-1 text-[0.75rem] text-muted">
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">文件名：</dt>
                <dd className="break-all text-ink">{s.fileName}</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">大小与分片：</dt>
                <dd className="font-mono tabular-nums">{formatFileSize(s.size)} · {s.totalChunks} 片</dd>
              </div>
              <div className="flex items-start gap-1.5">
                <dt className="shrink-0 font-medium text-ink">SHA-256：</dt>
                <dd className="min-w-0 font-mono break-all">{s.sha256}</dd>
              </div>
            </dl>
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[0.75rem] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[1.75rem] font-bold tracking-[0.18em] text-ink"
              data-testid="att-fetch-pair-code-requester"
            >
              {s.pairCode}
            </div>
            <div className="mt-1 text-[0.6875rem] text-muted">
              {s.phase === "awaiting_approval"
                ? "请在旧设备上核对此验证码与文件信息后选择「允许发送」"
                : "仅本次会话有效，传输完成后自动销毁临时密钥"}
            </div>
          </div>

          {(s.phase === "receiving" || s.phase === "verifying") && (
            <div className="space-y-1.5">
              <ProgressBar
                current={s.receivedChunks}
                total={s.totalChunks}
                label={
                  s.phase === "verifying"
                    ? "正在校验完整性并加密落盘…"
                    : `已接收并落盘 ${s.receivedChunks} / ${s.totalChunks} 片`
                }
              />
              {s.phase === "verifying" && (
                <p className="text-[0.75rem] text-muted">校验完成并确认落盘前不会标记为已保存。</p>
              )}
            </div>
          )}

          {s.phase === "done" && (
            <p role="status" className="rounded-lg bg-sage/15 px-3 py-2 text-[0.75rem] text-ink" data-testid="att-fetch-done-requester">
              附件已通过 SHA-256 完整性校验并加密保存到本机，不会重复添加聊天消息。
            </p>
          )}

          {(s.phase === "error" || s.phase === "rejected" || s.phase === "cancelled") && s.error && (
            <div className="space-y-1.5">
              <p role="alert" className="error" data-testid="att-fetch-error-requester">{s.error}</p>
              {s.rejectReason === "offline" && (
                <p className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay" data-testid="att-fetch-offline-tip">
                  请确认旧设备已打开密鸽并连接同一私人中继，然后选择「重试取回」。
                </p>
              )}
              {s.rejectReason === "not_found" && (
                <p className="rounded-lg bg-peach px-3 py-2 text-[0.75rem] text-clay" data-testid="att-fetch-not-found-tip">
                  旧设备本机未找到完整原件，可在旧设备确认文件未被清理或手动重新发送。
                </p>
              )}
            </div>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            {s.phase === "awaiting_approval" && (
              <button
                type="button"
                className={secondaryBtnCls}
                onClick={() => void cancelAttachmentFetch?.("requester", s.sessionId)}
              >
                取消
              </button>
            )}
            {(s.phase === "receiving" || s.phase === "verifying") && (
              <button
                type="button"
                className={secondaryBtnCls + " text-danger"}
                onClick={() => void cancelAttachmentFetch?.("requester", s.sessionId)}
              >
                取消取回
              </button>
            )}
            {canRetry && (
              <button
                type="button"
                className={secondaryBtnCls}
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    dismissAttachmentFetchModal?.("requester", s.sessionId);
                    await requestAttachmentFetch?.({
                      messageId: s.messageId,
                      conversationKey: s.conversationKey,
                      targetDeviceId: s.targetDeviceId,
                      targetDeviceName: s.targetDeviceName,
                    });
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                重试取回
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissAttachmentFetchModal?.("requester", s.sessionId)}
              >
                {s.phase === "done" ? "完成" : "关闭"}
              </button>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  return null;
}
