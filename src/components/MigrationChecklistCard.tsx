// 换机范围清单、导入后下一步指引与本机附件原件盘点组件
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { tauri } from "../lib/db";
import {
  MIGRATION_EXPORT_SCOPE,
  buildTerminalTransferKey,
  classifyAttachmentStatus,
  computeAttachmentInventory,
  evaluateOldDeviceStatus,
  extractAttachmentRefsFromMessages,
  probeAttachmentSlots,
  type AttachmentProbeResult,
  type MigrationHandoff,
  type OutgoingHistorySyncWithStats,
} from "../lib/migrationChecklist";
import type { FileTransferState, Message, RelayDeviceInfo } from "../lib/types";
import { Icon, primaryBtnCls, secondaryBtnCls } from "./common";

function useAttachmentInventoryProbe(
  messagesByConv: Record<string, Message[]>,
  fileTransfers: Record<string, FileTransferState>,
  enabled = true,
) {
  const [probeState, setProbeState] = useState<{
    key: string;
    map: Record<string, AttachmentProbeResult>;
  }>({ key: "", map: {} });
  const [checking, setChecking] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const extracted = useMemo(
    () => extractAttachmentRefsFromMessages(messagesByConv),
    [messagesByConv],
  );
  const slotKey = extracted.uniqueStorageIds.join(",");
  const terminalKey = useMemo(
    () => buildTerminalTransferKey(extracted.uniqueStorageIds, fileTransfers),
    [extracted.uniqueStorageIds, fileTransfers],
  );
  const probeKey = `${slotKey}#${terminalKey}#${refreshTick}`;

  useEffect(() => {
    if (!enabled) {
      setChecking(false);
      return;
    }
    if (extracted.uniqueStorageIds.length === 0) {
      setProbeState({ key: probeKey, map: {} });
      setChecking(false);
      return;
    }
    let alive = true;
    const key = probeKey;
    setChecking(true);
    void probeAttachmentSlots(extracted.uniqueStorageIds, (sid) => tauri.attachmentInfo(sid))
      .then((res) => {
        if (!alive) return;
        setProbeState({ key, map: res });
      })
      .finally(() => {
        if (alive) setChecking(false);
      });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, probeKey]);

  const effectiveProbeMap = useMemo<Record<string, AttachmentProbeResult>>(() => {
    if (extracted.uniqueStorageIds.length === 0) return {};
    return probeState.key === probeKey ? probeState.map : {};
  }, [extracted.uniqueStorageIds.length, probeState, probeKey]);

  const hasCurrentProbe =
    extracted.uniqueStorageIds.length === 0 || probeState.key === probeKey;

  const stats = useMemo(
    () => computeAttachmentInventory(extracted.items, fileTransfers, effectiveProbeMap),
    [extracted.items, fileTransfers, effectiveProbeMap],
  );

  const recheck = useCallback(() => setRefreshTick((n) => n + 1), []);

  const largePendingCount = useMemo(() => {
    const maxFetchBytes = 16 * 1024 * 1024;
    return extracted.items.filter(
      (item) => item.att.size > maxFetchBytes && classifyAttachmentStatus(item, fileTransfers, effectiveProbeMap) === "placeholder_pending",
    ).length;
  }, [extracted.items, fileTransfers, effectiveProbeMap]);

  return { stats, checking: checking || (enabled && !hasCurrentProbe), recheck, largePendingCount };
}

function ExportScopeSummaryFull({
  messagesByConv,
  fileTransfers,
  enabled = true,
}: {
  messagesByConv: Record<string, Message[]>;
  fileTransfers: Record<string, FileTransferState>;
  enabled?: boolean;
}) {
  const { stats, checking } = useAttachmentInventoryProbe(messagesByConv, fileTransfers, enabled);

  return (
    <div
      className="mt-3 rounded-xl bg-linen p-3.5 text-[0.75rem] leading-5 ring-1 ring-line"
      data-testid="migration-export-scope"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <span className="text-[0.8125rem] font-semibold text-ink">换机导出范围清单</span>
        <span className="text-muted tabular-nums">
          {!enabled && stats.total > 0
            ? "打开本页后自动核对本机原件"
            : checking && stats.total > 0
              ? "正在核对本机原件…"
              : `本机附件：${stats.saved} 已保存 · ${stats.placeholderPending} 待补 · ${stats.failed} 失败 · ${stats.skipped} 跳过`}
        </span>
      </div>
      <dl className="space-y-1.5 text-body">
        {MIGRATION_EXPORT_SCOPE.map((item) => (
          <div key={item.id} className="flex items-start gap-2">
            <dt className="w-16 shrink-0 font-medium text-ink">{item.label}</dt>
            <dd className="min-w-0 flex-1 text-muted">{item.includedInFullBackup}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function ExportScopeSummary({
  messagesByConv,
  fileTransfers,
  compact = false,
  enabled = true,
}: {
  messagesByConv: Record<string, Message[]>;
  fileTransfers: Record<string, FileTransferState>;
  compact?: boolean;
  enabled?: boolean;
}) {
  // 精简确认文案不触发任何附件 IPC 探测
  if (compact) {
    return (
      <div
        className="mb-3 space-y-1 rounded-lg bg-paper px-3 py-2 text-[0.75rem] leading-5 text-body ring-1 ring-line"
        data-testid="export-scope-confirm"
      >
        {MIGRATION_EXPORT_SCOPE.map((item) => (
          <div key={item.id} className="flex items-start gap-1.5">
            <span className="shrink-0 font-semibold text-ink">{item.label}：</span>
            <span className="text-muted">{item.includedInFullBackup}</span>
          </div>
        ))}
      </div>
    );
  }

  return (
    <ExportScopeSummaryFull
      messagesByConv={messagesByConv}
      fileTransfers={fileTransfers}
      enabled={enabled}
    />
  );
}

export function PostImportChecklistCard({
  handoff,
  onDismissHandoff,
  relayStatus,
  relayConnGen = 0,
  relayDeviceSyncEnabled,
  relayDevices,
  currentDeviceId,
  outgoingHistorySync = null,
  messagesByConv,
  fileTransfers,
  hiddenPrefsCorrupted = false,
  enabled = true,
  onOpenRelay,
  onRefreshDevices,
  onRequestHistorySync,
  onOpenTransferCenter,
}: {
  handoff: MigrationHandoff | null;
  onDismissHandoff: () => void;
  relayStatus?: string;
  relayConnGen?: number;
  relayDeviceSyncEnabled?: boolean;
  relayDevices?: RelayDeviceInfo[];
  currentDeviceId?: string;
  outgoingHistorySync?: OutgoingHistorySyncWithStats | null;
  messagesByConv: Record<string, Message[]>;
  fileTransfers: Record<string, FileTransferState>;
  hiddenPrefsCorrupted?: boolean;
  enabled?: boolean;
  onOpenRelay?: () => void;
  onRefreshDevices?: () => Promise<unknown> | unknown;
  onRequestHistorySync?: (device: RelayDeviceInfo) => Promise<boolean> | boolean;
  onOpenTransferCenter?: () => void;
}) {
  const isKeyOnlyImport = handoff?.kind === "pgp_private_key";
  const oldDevice = useMemo(
    () =>
      evaluateOldDeviceStatus({
        relayStatus,
        relayDeviceSyncEnabled,
        relayDevices,
        currentDeviceId,
      }),
    [relayStatus, relayDeviceSyncEnabled, relayDevices, currentDeviceId],
  );
  const { stats, checking, recheck, largePendingCount } = useAttachmentInventoryProbe(messagesByConv, fileTransfers, enabled);
  const [refreshingDevices, setRefreshingDevices] = useState(false);
  const [submittingSync, setSubmittingSync] = useState(false);
  const [syncRequestError, setSyncRequestError] = useState("");
  const [lastCompletedSync, setLastCompletedSync] = useState<{
    sessionId: string;
    targetDeviceId: string;
    targetDeviceName: string;
    importedMessages: number;
    importedContacts: number;
    importedGroups: number;
    skippedIncompatibleMessages: number;
    omittedMessages: number;
  } | null>(null);
  const oldDevices = useMemo(
    () => (relayDevices ?? []).filter((device) => !device.isCurrent && device.deviceId !== currentDeviceId),
    [relayDevices, currentDeviceId],
  );
  const onlineOldDevices = useMemo(
    () => oldDevices.filter((device) => device.online),
    [oldDevices],
  );
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>("");
  useEffect(() => {
    if (onlineOldDevices.length === 0) {
      setSelectedDeviceId("");
      return;
    }
    setSelectedDeviceId((prev) =>
      onlineOldDevices.some((d) => d.deviceId === prev) ? prev : onlineOldDevices[0].deviceId,
    );
  }, [onlineOldDevices]);
  const selectedOnlineDevice =
    onlineOldDevices.find((device) => device.deviceId === selectedDeviceId) ?? onlineOldDevices[0];

  // I-8: 连接代次切换、更换目标设备或进入新的非完成阶段时清除旧请求错误，避免将旧设备的恢复数归因到当前尝试
  useEffect(() => {
    setSyncRequestError("");
  }, [relayConnGen, selectedOnlineDevice?.deviceId, outgoingHistorySync?.sessionId, outgoingHistorySync?.phase]);

  // 仅从真实完成的同步会话记录最近一次完成结果，并绑定来源设备与会话上下文
  useEffect(() => {
    if (outgoingHistorySync?.phase === "done") {
      setLastCompletedSync({
        sessionId: outgoingHistorySync.sessionId,
        targetDeviceId: outgoingHistorySync.targetDeviceId,
        targetDeviceName: outgoingHistorySync.targetDeviceName,
        importedMessages: Math.max(0, outgoingHistorySync.importedMessages ?? 0),
        importedContacts: Math.max(0, outgoingHistorySync.importedContacts ?? 0),
        importedGroups: Math.max(0, outgoingHistorySync.importedGroups ?? 0),
        skippedIncompatibleMessages: Math.max(0, outgoingHistorySync.skippedIncompatibleMessages ?? 0),
        omittedMessages: Math.max(0, outgoingHistorySync.omittedMessages ?? 0),
      });
    } else if (
      outgoingHistorySync &&
      (outgoingHistorySync.phase === "awaiting_approval" ||
        outgoingHistorySync.phase === "receiving" ||
        outgoingHistorySync.phase === "rejected" ||
        outgoingHistorySync.phase === "cancelled" ||
        outgoingHistorySync.phase === "error")
    ) {
      // 若对同一设备发起了新的同步尝试或该尝试失败/取消/被拒，清除其过时的“本次已恢复”缓存
      setLastCompletedSync((prev) =>
        prev && prev.targetDeviceId === outgoingHistorySync.targetDeviceId ? null : prev,
      );
    }
  }, [
    outgoingHistorySync?.phase,
    outgoingHistorySync?.sessionId,
    outgoingHistorySync?.targetDeviceId,
    outgoingHistorySync?.targetDeviceName,
    outgoingHistorySync?.importedMessages,
    outgoingHistorySync?.importedContacts,
    outgoingHistorySync?.importedGroups,
    outgoingHistorySync?.skippedIncompatibleMessages,
    outgoingHistorySync?.omittedMessages,
  ]);

  const isSyncActive = Boolean(
    outgoingHistorySync &&
      (outgoingHistorySync.phase === "awaiting_approval" || outgoingHistorySync.phase === "receiving"),
  );
  const isSelectedSyncActive = Boolean(
    isSyncActive && selectedOnlineDevice && outgoingHistorySync?.targetDeviceId === selectedOnlineDevice.deviceId,
  );
  const syncEndedUnsuccessfully = Boolean(
    outgoingHistorySync &&
      (outgoingHistorySync.phase === "rejected" ||
        outgoingHistorySync.phase === "cancelled" ||
        outgoingHistorySync.phase === "error") &&
      (!selectedOnlineDevice || outgoingHistorySync.targetDeviceId === selectedOnlineDevice.deviceId),
  );

  // Minor I-8: 仅当当前所选设备与最近完成会话匹配且未处于等待/接收/拒绝/取消/错误态时，才展示为“本次已恢复”
  const completedForSelected =
    outgoingHistorySync?.phase === "done" &&
    (!selectedOnlineDevice || outgoingHistorySync.targetDeviceId === selectedOnlineDevice.deviceId)
      ? {
          sessionId: outgoingHistorySync.sessionId,
          targetDeviceId: outgoingHistorySync.targetDeviceId,
          targetDeviceName: outgoingHistorySync.targetDeviceName,
          importedMessages: Math.max(0, outgoingHistorySync.importedMessages ?? 0),
          importedContacts: Math.max(0, outgoingHistorySync.importedContacts ?? 0),
          importedGroups: Math.max(0, outgoingHistorySync.importedGroups ?? 0),
          skippedIncompatibleMessages: Math.max(0, outgoingHistorySync.skippedIncompatibleMessages ?? 0),
          omittedMessages: Math.max(0, outgoingHistorySync.omittedMessages ?? 0),
        }
      : !isSyncActive &&
          !syncEndedUnsuccessfully &&
          lastCompletedSync &&
          (!selectedOnlineDevice || lastCompletedSync.targetDeviceId === selectedOnlineDevice.deviceId)
        ? lastCompletedSync
        : null;
  const previousCompletedOtherDevice =
    !completedForSelected &&
    !isSyncActive &&
    !syncEndedUnsuccessfully &&
    lastCompletedSync &&
    selectedOnlineDevice &&
    lastCompletedSync.targetDeviceId !== selectedOnlineDevice.deviceId
      ? lastCompletedSync
      : null;

  const recordCount = useMemo(
    () => Object.values(messagesByConv).reduce((sum, list) => sum + (Array.isArray(list) ? list.length : 0), 0),
    [messagesByConv],
  );

  async function refreshDevices() {
    if (!onRefreshDevices || refreshingDevices) return;
    setRefreshingDevices(true);
    try {
      await onRefreshDevices();
    } finally {
      setRefreshingDevices(false);
    }
  }

  async function requestHistory() {
    if (!selectedOnlineDevice || !onRequestHistorySync || submittingSync || isSyncActive) return;
    setSubmittingSync(true);
    setSyncRequestError("");
    try {
      const started = await onRequestHistorySync(selectedOnlineDevice);
      if (started !== true) {
        setSyncRequestError("未能发起历史记录同步，请确认中继在线且旧设备处于活跃状态后重试。");
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setSyncRequestError(msg ? msg.replace(/^Error:\s*/, "") : "发起历史记录同步失败，请重试。");
    } finally {
      setSubmittingSync(false);
    }
  }

  const syncStatusDetail = (() => {
    if (syncRequestError) return syncRequestError;
    if (isSelectedSyncActive && outgoingHistorySync) {
      return outgoingHistorySync.phase === "awaiting_approval"
        ? `已向「${outgoingHistorySync.targetDeviceName}」发送同步请求，等待旧设备确认…`
        : `正在从「${outgoingHistorySync.targetDeviceName}」接收历史记录（${outgoingHistorySync.receivedBatches}/${Math.max(1, outgoingHistorySync.totalBatches)} 批）…`;
    }
    if (isSyncActive && outgoingHistorySync) {
      return `正在与「${outgoingHistorySync.targetDeviceName}」同步历史记录，完成后可向其他设备发起拉取。`;
    }
    if (syncEndedUnsuccessfully && outgoingHistorySync) {
      if (outgoingHistorySync.error) return outgoingHistorySync.error;
      if (outgoingHistorySync.phase === "rejected") return "对方设备已拒绝本次同步请求，可重新发起或更换设备。";
      if (outgoingHistorySync.phase === "cancelled") return "本次历史同步已取消，可重新发起拉取。";
      return "历史同步未能完成，请重试。";
    }
    if (completedForSelected) {
      const notes: string[] = [];
      if (completedForSelected.omittedMessages > 0) {
        notes.push(`来源未包含 ${completedForSelected.omittedMessages} 条记录`);
      }
      if (completedForSelected.skippedIncompatibleMessages > 0) {
        notes.push(`接收端安全跳过 ${completedForSelected.skippedIncompatibleMessages} 条旧版来源不明的未确认记录`);
      }
      const extraNote = notes.length > 0 ? `，${notes.join("，")}` : "";
      return `已从「${completedForSelected.targetDeviceName}」完成同步（本次已恢复 ${completedForSelected.importedMessages} 条记录${extraNote}），如需增量补拉可再次发起。`;
    }
    return oldDevice.detail;
  })();

  const syncButtonLabel = submittingSync
    ? "正在发起…"
    : isSelectedSyncActive
      ? outgoingHistorySync?.phase === "receiving"
        ? "正在同步历史记录…"
        : "等待旧设备确认…"
      : isSyncActive
        ? "已有同步进行中…"
        : syncEndedUnsuccessfully || Boolean(syncRequestError)
          ? "重试拉取历史记录"
          : "立即拉取历史记录";

  return (
    <div
      className={
        handoff
          ? "rounded-xl bg-peach/60 p-3.5 text-[0.8125rem] leading-5 ring-1 ring-line"
          : "protection-card space-y-2.5 text-[0.8125rem] leading-5"
      }
      data-testid="migration-post-import-checklist"
      role={handoff ? "status" : undefined}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5 font-semibold text-ink">
            <Icon
              name={handoff ? (isKeyOnlyImport ? "alert" : "check") : "info"}
              size={15}
              className={handoff ? (isKeyOnlyImport ? "text-clay" : "text-safe") : "text-muted"}
            />
            <span>
              {handoff
                ? handoff.kind === "full_backup"
                  ? "完整加密备份已导入 · 新设备下一步"
                  : "经典 PGP 私钥已导入 · 无法从原旧机同步历史"
                : "换机清单与原件状态"}
            </span>
          </div>
          {handoff && (
            <p className="mt-1 text-[0.75rem] text-body">
              {handoff.kind === "full_backup"
                ? "身份私钥、抗量子身份锚与证书链已恢复。备份不含聊天记录与附件原件，请按以下步骤继续。"
                : "仅导入经典 PGP 私钥（.asc / .pgp）已生成全新抗量子密钥，无法与原旧机同步历史记录；如需迁移聊天记录，请从旧机导出同一套完整加密身份备份（.pigeon.json）后重新导入。"}
            </p>
          )}
        </div>
        {handoff && (
          <button
            type="button"
            className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
            onClick={onDismissHandoff}
          >
            收起提示
          </button>
        )}
      </div>

      <ol className="mt-2.5 space-y-2.5 text-[0.75rem] leading-5 text-body" data-testid="migration-four-step-flow">
        <li className="flex items-start gap-2">
          <span className="mt-0.5 font-mono text-muted">1.</span>
          <div className="min-w-0 flex-1">
            <span className="font-medium text-ink">身份就绪：</span>
            <span className="text-muted">
              {isKeyOnlyImport
                ? "已生成全新的抗量子密钥环，与原旧机不兼容；请勿将原旧机历史记录同步至此身份，并提醒联系人重新核验新公钥与安全码。"
                : "当前身份已在本机解锁就绪。"}
            </span>
          </div>
        </li>
        <li className="flex items-start gap-2">
          <span className="mt-0.5 font-mono text-muted">2.</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-ink">连接同一私人中继：</span>
              {!isKeyOnlyImport && relayStatus !== "online" && onOpenRelay && (
                <button type="button" className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"} onClick={onOpenRelay}>
                  <Icon name="link" size={14} />打开连接
                </button>
              )}
            </div>
            {isKeyOnlyImport ? (
              <div className="text-muted">单钥导入不支持历史同步，请先导入同一套完整加密身份备份。</div>
            ) : relayStatus === "online" ? (
              <div
                className={oldDevice.kind === "ready" ? "text-safe" : "text-clay"}
                data-testid="migration-relay-ready"
              >
                {oldDevice.kind === "ready"
                  ? "已连接同一私人中继，已检测到同身份旧设备在线。"
                  : oldDevice.kind === "old_device_offline"
                    ? "已连接私人中继，检测到同身份旧设备当前离线。"
                    : "已连接中继，待确认旧设备在线（暂未发现同身份在线旧设备，请确认旧设备已连接同一私人中继）。"}
              </div>
            ) : (
              <div className="text-muted">未连接私人中继，连接后才能查看旧设备在线状态并同步记录。</div>
            )}
          </div>
        </li>
        <li className="flex items-start gap-2">
          <span className="mt-0.5 font-mono text-muted">3.</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-ink">等待旧设备上线并同步：</span>
              {!isKeyOnlyImport && relayStatus === "online" && onRefreshDevices && (
                <button
                  type="button"
                  className={secondaryBtnCls + " min-h-8 px-2.5 text-xs"}
                  disabled={refreshingDevices}
                  onClick={() => void refreshDevices()}
                >
                  <Icon name="refresh" size={14} />{refreshingDevices ? "刷新中…" : "刷新状态"}
                </button>
              )}
            </div>
            {isKeyOnlyImport ? (
              <>
                <span
                  className="font-medium text-clay"
                  data-testid="old-device-sync-status"
                  data-status="incompatible_key_only"
                >
                  单钥导入不支持从原旧机同步历史记录
                </span>
                <div className="text-muted">
                  如需从旧机迁移联系人、群组与聊天记录，请在旧机导出同一套「完整加密身份备份（.pigeon.json）」，再于新身份槽或清空后重新导入。
                </div>
              </>
            ) : oldDevice.kind === "ready" && selectedOnlineDevice ? (
              <>
                <span className="font-medium text-safe" data-testid="old-device-sync-status" data-status="ready">{oldDevice.title}</span>
                {onlineOldDevices.length > 1 ? (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2" role="group" aria-label="选择目标旧设备">
                    <label className="text-xs text-muted" htmlFor="migration-target-device-select">
                      目标旧设备：
                    </label>
                    <select
                      id="migration-target-device-select"
                      className="rounded-lg border border-line bg-surface px-2.5 py-1 text-xs text-ink"
                      value={selectedOnlineDevice.deviceId}
                      disabled={submittingSync || isSyncActive}
                      onChange={(e) => setSelectedDeviceId(e.target.value)}
                    >
                      {onlineOldDevices.map((dev) => {
                        const label = dev.deviceName.trim() || `设备 ${dev.deviceId.slice(0, 8)}`;
                        return (
                          <option key={dev.deviceId} value={dev.deviceId}>
                            {label}（{dev.deviceId.slice(0, 8)}）
                          </option>
                        );
                      })}
                    </select>
                  </div>
                ) : (
                  <div className="mt-0.5 text-xs text-body">
                    目标旧设备：{selectedOnlineDevice.deviceName.trim() || `设备 ${selectedOnlineDevice.deviceId.slice(0, 8)}`}（
                    <span className="font-mono">{selectedOnlineDevice.deviceId.slice(0, 8)}</span>）
                  </div>
                )}
                <div
                  className={syncRequestError || syncEndedUnsuccessfully ? "mt-1 text-danger" : "mt-1 text-muted"}
                  role={syncRequestError || syncEndedUnsuccessfully ? "alert" : undefined}
                >
                  {syncStatusDetail}
                </div>
                {onRequestHistorySync && (
                  <button
                    type="button"
                    className={primaryBtnCls + " mt-2 min-h-11 text-xs"}
                    disabled={submittingSync || isSyncActive}
                    onClick={() => void requestHistory()}
                  >
                    <Icon name="download" size={14} />{syncButtonLabel}
                  </button>
                )}
              </>
            ) : (
              <>
                <span
                  className={oldDevice.tone === "ok" ? "font-medium text-safe" : "font-medium text-clay"}
                  data-testid="old-device-sync-status"
                  data-status={oldDevice.kind}
                >
                  {oldDevice.title}
                </span>
                <div className="text-muted">{oldDevice.detail}</div>
              </>
            )}
          </div>
        </li>
        <li className="flex items-start gap-2">
          <span className="mt-0.5 font-mono text-muted">4.</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-ink tabular-nums" data-testid="device-attachment-inventory">
                同步后原件盘点与直达：
                {!enabled && stats.total > 0
                  ? "本机现有附件：切换至本页后自动核对"
                  : checking && stats.total > 0
                    ? "本机现有附件：正在核对原件…"
                    : `本机现有附件：${stats.saved} 已保存 · ${stats.placeholderPending} 待补 · ${stats.failed} 失败 · ${stats.skipped} 跳过`}
              </span>
              {stats.total > 0 && (
                <button
                  type="button"
                  className={secondaryBtnCls + " min-h-7 px-2 py-0.5 text-xs"}
                  disabled={checking || !enabled}
                  onClick={recheck}
                >
                  重新检查原件
                </button>
              )}
            </div>
            <div className="text-muted">
              {hiddenPrefsCorrupted
                ? "本机当前可见记录：隐藏保护生效中，暂不统计"
                : `本机当前可见记录：${recordCount} 条`}
              {completedForSelected
                ? ` · 本次已恢复：${completedForSelected.importedMessages} 条记录`
                : previousCompletedOtherDevice
                  ? ` · 上次从「${previousCompletedOtherDevice.targetDeviceName}」恢复了 ${previousCompletedOtherDevice.importedMessages} 条记录`
                  : ""}
              {" · "}待补附件 ≤16 MiB：{Math.max(0, stats.placeholderPending - largePendingCount)} · 无法自动取回 &gt;16 MiB：{largePendingCount}。备份与历史同步均不含附件原件。{isKeyOnlyImport
                ? "单钥导入生成了新抗量子密钥，无法向原旧机请求取回原件；如需原件请在旧设备本地导出后传输。"
                : stats.placeholderPending > 0
                  ? "待补附件目前仅存占位信息；未取消且 ≤ 16 MiB 的非房间占位可在聊天卡片向在线旧设备请求取回（需明确批准），更大文件请在旧设备本地导出后传输。"
                  : "后续如同步了含附件的历史消息，对应附件会先显示为仅占位待补；≤ 16 MiB 的非房间占位可在聊天卡片请求在线旧设备批准取回。"}
            </div>
            {onOpenTransferCenter && (stats.placeholderPending > 0 || stats.failed > 0) && (
              <button type="button" className={secondaryBtnCls + " mt-2 min-h-11 text-xs"} onClick={onOpenTransferCenter}>
                <Icon name="inbox" size={14} />前往传输中心
              </button>
            )}
          </div>
        </li>
      </ol>
    </div>
  );
}
