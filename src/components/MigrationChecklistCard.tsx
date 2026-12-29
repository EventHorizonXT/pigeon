// 换机范围清单、导入后下一步指引与本机附件原件盘点组件
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { tauri } from "../lib/db";
import {
  MIGRATION_EXPORT_SCOPE,
  buildTerminalTransferKey,
  computeAttachmentInventory,
  evaluateOldDeviceStatus,
  extractAttachmentRefsFromMessages,
  probeAttachmentSlots,
  type AttachmentProbeResult,
  type MigrationHandoff,
} from "../lib/migrationChecklist";
import type { FileTransferState, Message, RelayDeviceInfo } from "../lib/types";
import { Icon, secondaryBtnCls } from "./common";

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

  return { stats, checking: checking || (enabled && !hasCurrentProbe), recheck };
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
  relayDeviceSyncEnabled,
  relayDevices,
  currentDeviceId,
  messagesByConv,
  fileTransfers,
  enabled = true,
}: {
  handoff: MigrationHandoff | null;
  onDismissHandoff: () => void;
  relayStatus?: string;
  relayDeviceSyncEnabled?: boolean;
  relayDevices?: RelayDeviceInfo[];
  currentDeviceId?: string;
  messagesByConv: Record<string, Message[]>;
  fileTransfers: Record<string, FileTransferState>;
  enabled?: boolean;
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
  const { stats, checking, recheck } = useAttachmentInventoryProbe(messagesByConv, fileTransfers, enabled);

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

      <ol className="mt-2.5 space-y-2 text-[0.75rem] leading-5 text-body">
        <li className="flex items-start gap-2">
          <span className="mt-0.5 font-mono text-muted">1.</span>
          <div className="min-w-0 flex-1">
            <span className="font-medium text-ink">身份状态：</span>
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
          <span className="mt-0.5 font-mono text-muted">3.</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-ink tabular-nums" data-testid="device-attachment-inventory">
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
              备份与历史同步均不含附件原件。{isKeyOnlyImport
                ? "单钥导入生成了新抗量子密钥，无法向原旧机请求取回原件；如需原件请在旧设备本地导出后传输。"
                : stats.placeholderPending > 0
                  ? "待补附件目前仅存占位信息；未取消且 ≤ 16 MiB 的非房间占位可在聊天卡片向在线旧设备请求取回（需明确批准），更大文件请在旧设备本地导出后传输。"
                  : "后续如同步了含附件的历史消息，对应附件会先显示为仅占位待补；≤ 16 MiB 的非房间占位可在聊天卡片请求在线旧设备批准取回。"}
            </div>
          </div>
        </li>
      </ol>
    </div>
  );
}
