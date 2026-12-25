// App 级多端加密历史同步弹窗（响应端审批/发送进度 + 请求端等待/接收进度）
import React, { useEffect, useState } from "react";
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
      <div className="flex items-center justify-between text-[12px] text-muted">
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

export default function HistorySyncModal() {
  const {
    incomingHistorySync,
    outgoingHistorySync,
    approveHistorySync,
    rejectHistorySync,
    cancelHistorySync,
    dismissHistorySyncModal,
  } = useStore();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);

  const needsTick =
    incomingHistorySync?.phase === "awaiting_approval" ||
    outgoingHistorySync?.phase === "awaiting_approval";

  useEffect(() => {
    if (!needsTick) return;
    setNowMs(Date.now());
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, [needsTick]);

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
          if (isTerminal) dismissHistorySyncModal("responder");
        }}
      >
        <div className="space-y-4">
          <div className="rounded-xl bg-linen p-3.5 text-[13px] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">请求设备：{s.requesterName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[12px] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <p className="mt-1.5 text-[12px] text-muted">
              即将经端到端加密通道定向发送：联系人 {s.totalContacts} · 私人中继群 {s.totalGroups} · 消息 {s.totalMessages} 条。附件仅同步占位信息（不含原件），中继收到确认后立即删除分片。
            </p>
            {formatOmissionSummary(s) && (
              <p
                className="mt-1.5 rounded-lg bg-peach px-2.5 py-1.5 text-[12px] text-clay"
                data-testid="history-omission-warning-responder"
              >
                {formatOmissionSummary(s)}
              </p>
            )}
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[12px] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[28px] font-bold tracking-[0.18em] text-ink"
              data-testid="history-pair-code-responder"
            >
              {s.pairCode}
            </div>
            <div className="mt-1 text-[11px] text-muted">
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
              <p className="flex items-center gap-1.5 rounded-lg bg-sage px-3 py-2 text-[13px] text-safe">
                <Icon name="check" size={15} />
                {s.deliveryState === "receiver_confirmed"
                  ? `对方新设备已确认接收完成（共 ${s.totalBatches} 批，${s.totalContacts} 位联系人，${s.totalGroups} 个群，${s.totalMessages} 条消息）。`
                  : `完成通知已由中继接收（共 ${s.totalBatches} 批，${s.totalContacts} 位联系人，${s.totalGroups} 个群，${s.totalMessages} 条消息），等待对方新设备最终确认。`}
              </p>
              {formatOmissionSummary(s) && (
                <p
                  className="rounded-lg bg-peach px-3 py-2 text-[12px] text-clay"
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
                      await rejectHistorySync("denied");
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
                      await approveHistorySync();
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
                onClick={() => void cancelHistorySync("responder")}
              >
                取消同步
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissHistorySyncModal("responder")}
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
        width={460}
        dismissible={isTerminal}
        ignoreGlobalSuspend
        onClose={() => {
          if (isTerminal) dismissHistorySyncModal("requester");
        }}
      >
        <div className="space-y-4">
          <div className="rounded-xl bg-linen p-3.5 text-[13px] leading-5 text-body ring-1 ring-line">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink">目标设备：{s.targetDeviceName}</span>
              {s.phase === "awaiting_approval" && (
                <span className="font-mono text-[12px] text-clay">
                  剩余 {formatCountdown(s.expiresAt, nowMs)}
                </span>
              )}
            </div>
            <p className="mt-1.5 text-[12px] text-muted">
              {s.phase === "awaiting_approval"
                ? "请在旧设备上核对这 6 位验证码并点击「允许同步」。"
                : "端到端加密传输中，仅在本机落库完成后向中继确认并删除批次。"}
            </p>
          </div>

          <div className="rounded-xl border border-line bg-paper px-4 py-3 text-center">
            <div className="text-[12px] text-muted">6 位核对验证码</div>
            <div
              className="mt-1 font-mono text-[28px] font-bold tracking-[0.18em] text-ink"
              data-testid="history-pair-code-requester"
            >
              {s.pairCode}
            </div>
          </div>

          {(s.phase === "receiving" || s.phase === "done") && (
            <div className="space-y-2">
              <ProgressBar
                current={s.receivedBatches}
                total={s.totalBatches}
                label={`已接收 ${s.receivedBatches} / ${s.totalBatches} 批`}
              />
              <div className="grid grid-cols-3 gap-2 rounded-lg bg-linen px-3 py-2 text-center text-[12px] text-body ring-1 ring-line">
                <div>
                  <div className="font-mono text-[14px] font-semibold text-ink">{s.importedContacts}</div>
                  <div className="text-muted">导入联系人</div>
                </div>
                <div>
                  <div className="font-mono text-[14px] font-semibold text-ink">{s.importedGroups}</div>
                  <div className="text-muted">导入群组</div>
                </div>
                <div>
                  <div className="font-mono text-[14px] font-semibold text-ink">{s.importedMessages}</div>
                  <div className="text-muted">导入消息</div>
                </div>
              </div>
              {(s.skippedContacts > 0 || s.skippedMessages > 0) && (
                <p className="text-[12px] text-muted">
                  已跳过/去重：联系人 {s.skippedContacts} 项，消息 {s.skippedMessages} 条。
                </p>
              )}
              {formatOmissionSummary(s) && (
                <p
                  className="rounded-lg bg-peach px-3 py-2 text-[12px] text-clay"
                  data-testid="history-omission-requester"
                >
                  发送端快照存在未包含记录：{formatOmissionSummary(s)}
                </p>
              )}
            </div>
          )}

          {(s.phase === "error" || s.phase === "rejected" || s.phase === "cancelled") && s.error && (
            <p role="alert" className="error">{s.error}</p>
          )}

          <div className="flex flex-wrap justify-end gap-2">
            {s.phase === "awaiting_approval" && (
              <button
                type="button"
                className={secondaryBtnCls}
                onClick={() => void cancelHistorySync("requester")}
              >
                取消
              </button>
            )}
            {s.phase === "receiving" && (
              <button
                type="button"
                className={secondaryBtnCls + " text-danger"}
                onClick={() => void cancelHistorySync("requester")}
              >
                取消同步
              </button>
            )}
            {isTerminal && (
              <button
                type="button"
                className={primaryBtnCls}
                onClick={() => dismissHistorySyncModal("requester")}
              >
                完成
              </button>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  return null;
}
