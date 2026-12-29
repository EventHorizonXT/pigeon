import React, { useEffect, useRef, useState } from "react";
import { formatTime, type FileTransferState, type Message, type RelayDeviceInfo } from "../lib/types";
import { useStore } from "../lib/store";
import type { OutgoingAttachmentFetchState, RequestAttachmentFetchParams } from "../lib/historySync";
import { evaluatePlaceholderFetchEligibility, findMatchingTransfer, verifyAttachmentInfoMatchesDescriptor } from "../lib/migrationChecklist";
import {
  formatFileSize,
  isImageMime,
  parseAttachmentMessage,
  type AttachmentDescriptor,
} from "../lib/fileTransfer";
import { tauri } from "../lib/db";
import { copyText, revokeTrackedPreviewUrl, type AttachmentVerifyExpectation } from "../lib/platform";
import { Avatar, ContextMenu, CopyButton, Icon, Spinner, type ContextMenuItem } from "./common";
import ImageLightbox from "./ImageLightbox";

export type MessageGroupPosition = "single" | "first" | "middle" | "last";

function CiphertextPanel({ blocks, quickCopy }: { blocks: string[]; quickCopy: boolean }) {
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (open) panel.current?.scrollIntoView?.({ block: "nearest" });
  }, [open]);
  return (
    <div className="cipher-panel" ref={panel}>
      <div className="flex flex-wrap items-center justify-end gap-2">
        {quickCopy && <CopyButton text={() => blocks.join("\n\n")} label="复制密文" className="quick-copy" />}
        <button type="button" className="cipher-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <Icon name="key" size={11} />
          密文块（{blocks.length}）
          <Icon name="chevronDown" size={11} className={open ? "rotate-180" : ""} />
        </button>
      </div>
      {open && (
        <div className="cipher-content">
          <div className="flex flex-wrap items-center justify-between gap-1">
            <span className="hint">可逐块复制，通过任意渠道发送。</span>
            {!quickCopy && <CopyButton text={() => blocks.join("\n\n")} label="全部复制" />}
          </div>
          <div className="max-h-64 overflow-y-auto">
            {blocks.map((block, index) => (
              <div key={index} className="cipher-block">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-body tabular-nums">{index + 1} / {blocks.length}</span>
                  <CopyButton text={block} label={`复制块 ${index + 1}`} />
                </div>
                <pre>{block}</pre>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function AttachmentCard({
  att,
  transfer,
  isOutgoing,
  messageId,
  conversationKey,
  outgoingFetch,
  otherDevices = [],
  relayOnlineForFetch = false,
  deviceSyncEnabled = false,
  refreshDevices,
  eligibility,
  onRequestFetch,
  onCancel,
  onRetryDownload,
  onSaveFile,
  onLoadPreview,
  toast,
  meta,
}: {
  att: AttachmentDescriptor;
  transfer?: FileTransferState;
  isOutgoing?: boolean;
  messageId?: number;
  conversationKey?: string;
  outgoingFetch?: OutgoingAttachmentFetchState | null;
  otherDevices?: RelayDeviceInfo[];
  relayOnlineForFetch?: boolean;
  deviceSyncEnabled?: boolean;
  refreshDevices?: () => Promise<RelayDeviceInfo[]>;
  eligibility: ReturnType<typeof evaluatePlaceholderFetchEligibility>;
  onRequestFetch?: (params: RequestAttachmentFetchParams) => Promise<boolean>;
  onCancel?: (transferKey: string) => void;
  onRetryDownload?: (storageId: string) => Promise<void>;
  onSaveFile: (
    storageId: string,
    name: string,
    mime: string,
    expect?: AttachmentVerifyExpectation,
  ) => Promise<string | null>;
  onLoadPreview: (
    storageId: string,
    mime: string,
    expect?: AttachmentVerifyExpectation,
  ) => Promise<string | null>;
  toast?: (text: string, kind?: "info" | "success" | "error") => void;
  meta?: React.ReactNode;
}) {
  const [diskReady, setDiskReady] = useState(false);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [lightboxOpen, setLightboxOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [requestingFetch, setRequestingFetch] = useState(false);
  const [localFetchNotice, setLocalFetchNotice] = useState<string | null>(null);
  const [inView, setInView] = useState(() => typeof IntersectionObserver === "undefined");
  const cardRef = useRef<HTMLDivElement>(null);
  const storageId = att.storageId ?? att.fileId;
  const isImage = isImageMime(att.mime, att.name);

  const matchesFetch = Boolean(
    outgoingFetch &&
      messageId !== undefined &&
      outgoingFetch.messageId === messageId &&
      outgoingFetch.storageId === storageId,
  );
  const fetchAwaiting = Boolean(matchesFetch && outgoingFetch?.phase === "awaiting_approval");
  const fetchActive = Boolean(
    matchesFetch &&
      (outgoingFetch?.phase === "awaiting_approval" ||
        outgoingFetch?.phase === "receiving" ||
        outgoingFetch?.phase === "verifying"),
  );
  const fetchFailed = Boolean(
    matchesFetch &&
      (outgoingFetch?.phase === "rejected" ||
        outgoingFetch?.phase === "cancelled" ||
        outgoingFetch?.phase === "error"),
  );
  // 取回任务失败或中断不会取消原消息。关闭弹窗后仍可从占位卡片重新选设备。
  const canFetchAgain = eligibility === "eligible" && !transfer?.canRetryDownload;
  const isCancelledAtt = Boolean(att.cancelled || (!canFetchAgain && transfer?.status === "cancelled"));
  const inProgress = !isCancelledAtt && (transfer?.status === "sending" || transfer?.status === "receiving");
  const failed = isCancelledAtt || (!canFetchAgain && transfer?.status === "error");
  // 严格保护：在等待确认、接收分片或校验落盘完成前，绝不展示「保存文件」
  const ready = !isCancelledAtt && !fetchActive && !fetchFailed && (transfer?.status === "ready" || (!transfer && diskReady));

  async function triggerFetch(targetDeviceId?: string, targetDeviceName?: string) {
    if (!onRequestFetch || messageId === undefined || !conversationKey || requestingFetch) return;
    setLocalFetchNotice(null);
    if (!relayOnlineForFetch || !deviceSyncEnabled) {
      setLocalFetchNotice("当前未连接私人中继或未开启多端同步，请上线后重试");
      return;
    }
    if (!targetDeviceId && pickerOpen && otherDevices.length > 1) {
      setPickerOpen(false);
      return;
    }
    setRequestingFetch(true);
    try {
      if (!targetDeviceId) {
        // 初次进入聊天或重连后只有设备数，列表可能为空或已过期。
        const devices = refreshDevices
          ? (await refreshDevices()).filter((d) => !d.isCurrent)
          : otherDevices;
        if (!cardRef.current) return;
        if (!devices.length) {
          setLocalFetchNotice("未发现其他同身份设备，请确认旧设备已连接同一中继后重试");
          return;
        }
        if (devices.length > 1) {
          setPickerOpen(true);
          return;
        }
        targetDeviceId = devices[0].deviceId;
        targetDeviceName = devices[0].deviceName;
      }
      const ok = await onRequestFetch({
        messageId,
        conversationKey,
        targetDeviceId,
        targetDeviceName,
      });
      if (ok) setPickerOpen(false);
    } catch {
      setLocalFetchNotice(targetDeviceId ? "取回请求发送失败，请重试" : "无法刷新设备列表，请检查中继连接后重试");
    } finally {
      setRequestingFetch(false);
    }
  }

  useEffect(() => {
    if (!isImage || inView || typeof IntersectionObserver === "undefined") return;
    const node = cardRef.current;
    if (!node) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setInView(true);
          observer.disconnect();
        }
      },
      { rootMargin: "200px" },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [isImage, inView]);

  useEffect(() => {
    setDiskReady(false);
    if (transfer && transfer.status !== "ready") return;
    let alive = true;
    tauri
      .attachmentInfo(storageId)
      .then((info) => {
        if (alive) setDiskReady(verifyAttachmentInfoMatchesDescriptor(info, att).status === "verified");
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [storageId, att.sha256, att.size, att.totalChunks, transfer?.status]);

  useEffect(() => {
    if (!isImage || !ready || !inView) return;
    let alive = true;
    let createdUrl: string | null = null;
    onLoadPreview(storageId, att.mime, { expectedSize: att.size, expectedSha256: att.sha256 })
      .then((url) => {
        if (!alive) {
          revokeTrackedPreviewUrl(url);
          return;
        }
        createdUrl = url;
        setPreviewUrl(url);
      })
      .catch(() => {});
    return () => {
      alive = false;
      revokeTrackedPreviewUrl(createdUrl);
    };
  }, [storageId, att.mime, att.size, att.sha256, isImage, ready, inView, onLoadPreview]);

  async function handleSave() {
    if (saving) return;
    setSaving(true);
    try {
      const saved = await onSaveFile(storageId, att.name, att.mime, {
        expectedSize: att.size,
        expectedSha256: att.sha256,
      });
      if (saved) toast?.(`已保存文件：${saved}`, "success");
    } catch (e) {
      toast?.(`保存文件失败：${e instanceof Error ? e.message : String(e)}`, "error");
    } finally {
      setSaving(false);
    }
  }

  const completed = transfer?.completedChunks ?? 0;
  const total = Math.max(1, transfer?.totalChunks ?? att.totalChunks);
  const rawPct = Math.round((completed / total) * 100);
  const pct = transfer?.status === "ready" ? 100 : Math.min(99, Math.max(0, rawPct));
  const stageLabel =
    transfer?.stage === "hashing"
      ? "正在计算文件校验和"
      : transfer?.stage === "verifying"
        ? "正在组装并校验完整性"
        : transfer?.status === "sending"
          ? "端到端加密上传中"
          : "正在流式接收并加密落盘";

  return (
    <div className="letter attachment-letter" ref={cardRef}>
      {isImage && previewUrl && (
        <button
          type="button"
          className="attachment-thumb-btn"
          onClick={() => setLightboxOpen(true)}
          aria-label={`放大查看图片 ${att.name}`}
        >
          <img src={previewUrl} alt={att.name} className="attachment-thumb" loading="lazy" />
        </button>
      )}
      <div className="attachment-card">
        <span className="attachment-icon" aria-hidden="true">
          <Icon name={isImage ? "image" : "file"} size={20} />
        </span>
        <div className="attachment-meta">
          <div className="attachment-name" title={att.name}>{att.name}</div>
          <div className="attachment-sub">
            <span>{formatFileSize(att.size)}</span>
            <span>·</span>
            <span className="font-mono" title={`SHA-256: ${att.sha256}`}>
              {att.sha256.slice(0, 8)}
            </span>
            {att.totalChunks > 1 && <span>· {att.totalChunks} 片</span>}
          </div>
        </div>
        {ready && (
          <button
            type="button"
            className="quiet-action shrink-0 bg-paper text-ink ring-1 ring-line"
            disabled={saving}
            onClick={() => void handleSave()}
          >
            <Icon name="download" size={14} />
            {saving ? "保存中…" : "保存文件"}
          </button>
        )}
        {inProgress && !fetchActive && onCancel && (
          <button
            type="button"
            className="quiet-action shrink-0 text-clay"
            onClick={() => onCancel(storageId)}
          >
            取消
          </button>
        )}
      </div>

      {inProgress && (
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
      )}

      {failed && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-danger">
            {isCancelledAtt
              ? isOutgoing
                ? "文件上传已取消，请重新选择文件发送"
                : "文件传输已取消"
              : transfer?.error || "文件传输失败"}
          </p>
          {!isOutgoing && onRetryDownload && transfer?.status === "error" && transfer?.canRetryDownload && (
            <button
              type="button"
              className="quiet-action shrink-0 text-xs text-ink bg-paper ring-1 ring-line px-2 py-0.5"
              onClick={() => void onRetryDownload(storageId)}
            >
              重试下载
            </button>
          )}
        </div>
      )}

      {fetchAwaiting && outgoingFetch && (
        <div className="mt-2 space-y-1 text-xs text-muted" role="status" aria-live="polite" data-testid="att-fetch-awaiting">
          <p className="text-ink">等待旧设备「{outgoingFetch.targetDeviceName}」确认发送…</p>
          <p className="font-mono text-[0.75rem] tabular-nums">核对验证码：{outgoingFetch.pairCode}</p>
        </div>
      )}

      {canFetchAgain && fetchFailed && outgoingFetch && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2" data-testid="att-fetch-failed">
          <p className="text-xs text-danger">{outgoingFetch.error || "附件取回失败，可重试"}</p>
          {onRequestFetch && outgoingFetch.rejectReason !== "too_large" && (
            <button
              type="button"
              className="quiet-action shrink-0 text-xs text-ink bg-paper ring-1 ring-line px-2 py-0.5"
              disabled={requestingFetch}
              onClick={() => void triggerFetch(outgoingFetch.targetDeviceId, outgoingFetch.targetDeviceName)}
            >
              {requestingFetch && <Spinner />}
              {requestingFetch ? "请求中…" : "重试取回"}
            </button>
          )}
        </div>
      )}

      {!inProgress && !failed && !fetchActive && !fetchFailed && !ready && (
        <div className="mt-2 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted">
              {att.syncedFromOtherDevice
                ? eligibility === "over_limit"
                  ? "原件超过取回上限，请在旧设备保存后另行传输。"
                  : transfer?.error || "来自其他设备 · 本机未缓存原件"
                : "等待接收完整分片，或本地附件已清理。"}
            </p>
            {canFetchAgain && onRequestFetch && messageId !== undefined && conversationKey && (
              <button
                type="button"
                className="quiet-action shrink-0 text-xs text-ink bg-paper ring-1 ring-line px-2 py-0.5"
                disabled={requestingFetch}
                aria-expanded={otherDevices.length > 1 ? pickerOpen : undefined}
                onClick={() => void triggerFetch()}
                data-testid="att-fetch-request-btn"
              >
                {requestingFetch && <Spinner />}
                {requestingFetch ? "请求中…" : otherDevices.length > 1 ? "选择设备取回" : "向旧设备取回"}
              </button>
            )}
          </div>
          {pickerOpen && otherDevices.length > 1 && (
            <div role="group" aria-label="选择取回原件的设备" className="rounded-lg bg-linen p-2 ring-1 ring-line space-y-1" data-testid="att-fetch-device-picker">
              {otherDevices.map((dev) => (
                <div key={dev.deviceId} className="flex items-center justify-between gap-2 text-xs">
                  <span className="truncate text-ink">
                    {dev.deviceName}
                    <span className="ml-1 text-[0.75rem] text-muted">{dev.online ? "（在线）" : "（离线）"}</span>
                  </span>
                  <button
                    type="button"
                    className="quiet-action shrink-0 text-xs text-ink bg-paper ring-1 ring-line px-2 py-0.5"
                    disabled={requestingFetch}
                    aria-label={`请求取回 · ${dev.deviceName}（${dev.online ? "在线" : "离线"}）`}
                    onClick={() => void triggerFetch(dev.deviceId, dev.deviceName)}
                  >
                    请求取回
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {localFetchNotice && !ready && !fetchActive && !att.cancelled && (
        <p className="text-xs text-clay" role="status" data-testid="att-fetch-local-notice">
          {localFetchNotice}
        </p>
      )}
      {att.caption && <p className="attachment-caption" dir="auto">{att.caption}</p>}

      {meta && <div className="attachment-meta-row">{meta}</div>}

      {lightboxOpen && previewUrl && (
        <ImageLightbox
          src={previewUrl}
          name={att.name}
          size={att.size}
          sha256={att.sha256}
          saving={saving}
          onSave={handleSave}
          onClose={() => setLightboxOpen(false)}
        />
      )}
    </div>
  );
}

const delivery: Record<Message["status"], { label: string; title: string; icon: string; tone?: string }> = {
  sending: { label: "发送中", title: "正在等待房间节点确认", icon: "refresh" },
  queued: { label: "排队中", title: "节点已确认暂存密文，等待对方上线", icon: "check" },
  sent: { label: "已发送", title: "已送达对方设备", icon: "checkDouble" },
  read: { label: "对方已读", title: "对方已读", icon: "checkDouble", tone: "receipt-read" },
  partial: { label: "部分送达", title: "部分成员队列已满，可选择重试", icon: "alert", tone: "text-clay" },
  failed: { label: "发送失败", title: "节点未确认或网络错误，可重试或复制密文块", icon: "alert", tone: "text-danger" },
  local: { label: "已加密，未发送", title: "请复制密文发给对方", icon: "lock" },
};

function VerifiedShieldBadge() {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    if (!open) return;
    const onOutside = (event: PointerEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onOutside);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onOutside);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <span className="verified-shield-wrap" ref={wrapRef}>
      <button
        type="button"
        className="verified-shield-btn"
        title="已验证签名"
        aria-label="已验证签名"
        aria-expanded={open}
        onClick={(event) => {
          event.stopPropagation();
          setOpen((prev) => !prev);
        }}
      >
        <Icon name="verified" size={14} />
      </button>
      <span className="verified-tooltip" role="tooltip" data-open={open}>
        已验证签名
      </span>
    </span>
  );
}

export default function MessageBubble({
  message,
  sender,
  groupPosition = "single",
  isDirectChat = false,
}: {
  message: Message;
  sender?: string | null;
  groupPosition?: MessageGroupPosition;
  isDirectChat?: boolean;
}) {
  const {
    retryMessage,
    retryIncomingFileDownload,
    toast,
    fileTransfers,
    cancelFileTransfer,
    saveAttachmentFile,
    loadAttachmentPreviewUrl,
    identity,
    settings,
    relayDevices = [],
    relayDeviceSyncEnabled = false,
    relayStatus = "disconnected",
    outgoingAttachmentFetch = null,
    requestAttachmentFetch,
    refreshRelayDevices,
  } = useStore();
  const [retrying, setRetrying] = useState(false);
  const [copiedBody, setCopiedBody] = useState(false);
  const [menuPos, setMenuPos] = useState<{ x: number; y: number; anchorEl: HTMLElement | null; fromToggle?: boolean } | null>(null);
  const moreMenuBtnRef = useRef<HTMLButtonElement>(null);
  const [attCopyMissing, setAttCopyMissing] = useState(false);
  const longPressTimer = useRef<number>();
  const copyResetTimer = useRef<number>();

  useEffect(() => () => {
    window.clearTimeout(longPressTimer.current);
    window.clearTimeout(copyResetTimer.current);
  }, []);

  const outgoing = message.direction === "out";
  const displaySender = (sender?.trim() || (outgoing ? identity?.name?.trim() || "我" : "对方"));
  const att = parseAttachmentMessage(message.body);
  const transfer = att && fileTransfers ? findMatchingTransfer(fileTransfers, att) : undefined;
  const attStorageId = att ? (att.storageId ?? att.fileId) : null;
  const shouldCheckMissingCopy = Boolean(
    outgoing &&
      att &&
      !att.cancelled &&
      transfer?.status !== "cancelled" &&
      transfer?.status !== "sending" &&
      transfer?.status !== "ready" &&
      (message.status === "failed" || message.status === "partial"),
  );
  useEffect(() => {
    if (!shouldCheckMissingCopy || !attStorageId) {
      setAttCopyMissing(false);
      return;
    }
    let alive = true;
    tauri
      .attachmentInfo(attStorageId)
      .then((info) => {
        if (alive) setAttCopyMissing(!info.exists || info.verified === false);
      })
      .catch(() => {
        // 读取失败时不误判缺失，保留兜底重试提示
      });
    return () => {
      alive = false;
    };
  }, [shouldCheckMissingCopy, attStorageId]);
  const readReceiptsEnabled = settings?.readReceipts !== false;
  const effectiveStatusKey: Message["status"] =
    message.status === "read" && !readReceiptsEnabled ? "sent" : message.status;
  const status = att && message.status === "local"
    ? transfer?.status === "sending"
      ? { label: "正在生成密文文件…", title: "正在流式加密并导出离线 .pigeon-file 文件", icon: "refresh" }
      : att.deliveryKind === "blob-download"
        ? {
            label: "已触发浏览器下载",
            title: "浏览器回退模式已触发 .pigeon-file 下载，请确认浏览器保存完成后发给对方",
            icon: "lock",
          }
        : att.deliveryKind === "native" || att.deliveryKind === "fsa"
          ? {
              label: "已导出密文文件",
              title: "离线 .pigeon-file 密文文件已确认写入磁盘，发送给对方即可离线解密",
              icon: "lock",
            }
          : {
              label: "已导出 / 已触发保存",
              title: "已生成离线 .pigeon-file 密文文件并导出（浏览器回退模式下已触发下载，请确认保存完成后发给对方）",
              icon: "lock",
            }
    : (delivery[effectiveStatusKey] ?? delivery.local);
  const isCancelledOutgoingAtt = Boolean(outgoing && att && (att.cancelled || transfer?.status === "cancelled"));
  const canRetry =
    outgoing &&
    !isCancelledOutgoingAtt &&
    !(Boolean(att) && attCopyMissing) &&
    (message.status === "failed" || message.status === "partial") &&
    (Boolean(att) || message.blocks.length > 0);

  const isClusterHead = groupPosition === "single" || groupPosition === "first";
  const showAvatarColumn = !isDirectChat;
  // L2 (A4): 群聊中头像与发信人昵称统一落在消息组首（first/single），顶对齐气泡
  const showAvatar = showAvatarColumn && isClusterHead;
  const showSenderName = !isDirectChat && isClusterHead;

  const inlineMeta = (
    <span className="bubble-inline-meta">
      <time dateTime={new Date(message.createdAt).toISOString()}>{formatTime(message.createdAt)}</time>
      {outgoing ? (
        <span className={status.tone} title={status.title} aria-label={status.label}>
          <Icon name={status.icon} size={13} />
          {effectiveStatusKey !== "sent" && effectiveStatusKey !== "read" && <span>{status.label}</span>}
        </span>
      ) : message.signatureOk ? (
        <VerifiedShieldBadge />
      ) : (
        <span className="text-clay" title="无法验证发送者签名">
          <Icon name="alert" size={13} />
          未验签
        </span>
      )}
    </span>
  );

  async function doRetry() {
    if (retrying) return;
    setRetrying(true);
    try {
      await retryMessage(message);
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setRetrying(false);
    }
  }

  async function copyPlainBody() {
    const text = att ? (att.caption || att.name) : message.body;
    try {
      await copyText(text);
      setCopiedBody(true);
      window.clearTimeout(copyResetTimer.current);
      copyResetTimer.current = window.setTimeout(() => setCopiedBody(false), 1500);
      toast?.("已复制消息内容", "success");
    } catch {
      toast?.("复制失败，请检查剪贴板权限后重试", "error");
    }
  }

  function openSecuritySummary() {
    const sigText = outgoing
      ? `发送状态：${status.label}`
      : message.signatureOk
        ? "发送者端到端签名已通过本机验证"
        : "警告：未能验证发送者签名";
    const blockText = message.blocks.length > 0 ? ` · ${message.blocks.length} 个密文块` : "";
    toast?.(`${sigText} · ${formatTime(message.createdAt)}${blockText}`, !outgoing && !message.signatureOk ? "error" : "info");
  }

  const menuItems: ContextMenuItem[] = [
    ...(!att || att.caption
      ? [{
          id: "copy-body",
          label: "复制正文",
          icon: "copy",
          onSelect: () => void copyPlainBody(),
        }]
      : []),
    ...(outgoing && message.blocks.length > 0
      ? [{
          id: "copy-blocks",
          label: "复制密文块",
          icon: "key",
          onSelect: async () => {
            try {
              await copyText(message.blocks.join("\n\n"));
              toast?.("已复制全部密文块", "success");
            } catch {
              toast?.("复制失败，请检查剪贴板权限后重试", "error");
            }
          },
        }]
      : []),
    {
      id: "security-info",
      label: "查看加密与签名状态",
      icon: "shield",
      onSelect: openSecuritySummary,
    },
    ...(canRetry
      ? [{
          id: "retry",
          label: "重试发送",
          icon: "refresh",
          separatorBefore: true,
          onSelect: () => void doRetry(),
        }]
      : []),
  ];

  function onContextMenu(event: React.MouseEvent) {
    // 若用户已划选文本，保留浏览器原生复制右键菜单
    if (window.getSelection?.()?.toString().trim()) return;
    event.preventDefault();
    setMenuPos({ x: event.clientX, y: event.clientY, anchorEl: moreMenuBtnRef.current });
  }

  function onTouchStart(event: React.TouchEvent) {
    if (event.touches.length !== 1) return;
    const touch = event.touches[0];
    window.clearTimeout(longPressTimer.current);
    longPressTimer.current = window.setTimeout(() => {
      setMenuPos({ x: touch.clientX, y: touch.clientY, anchorEl: moreMenuBtnRef.current });
    }, 500);
  }

  function cancelLongPress() {
    window.clearTimeout(longPressTimer.current);
  }

  return (
    <article
      className="message"
      data-msg-id={message.id}
      data-direction={message.direction}
      data-grouped={groupPosition}
      data-group-chat={showAvatarColumn ? "true" : undefined}
      onContextMenu={onContextMenu}
      onTouchStart={onTouchStart}
      onTouchMove={cancelLongPress}
      onTouchEnd={cancelLongPress}
      onTouchCancel={cancelLongPress}
    >
      <div className="message-row">
        {showAvatarColumn && (
          showAvatar
            ? <Avatar name={displaySender} size={32} />
            : <span className="message-avatar-slot" aria-hidden="true" />
        )}
        <div className="message-body">
          {showSenderName && <div className="message-sender">{displaySender}</div>}
          <div className="message-bubble-wrap">
            {att ? (
              <AttachmentCard
                key={`${message.id}:${attStorageId}`}
                att={att}
                transfer={transfer}
                isOutgoing={outgoing}
                messageId={message.id}
                conversationKey={message.groupId ?? (message.contactId !== null && message.contactId !== undefined ? String(message.contactId) : undefined)}
                outgoingFetch={outgoingAttachmentFetch}
                otherDevices={relayDevices.filter((d) => !d.isCurrent)}
                relayOnlineForFetch={relayStatus === "online"}
                deviceSyncEnabled={relayDeviceSyncEnabled}
                refreshDevices={refreshRelayDevices}
                eligibility={evaluatePlaceholderFetchEligibility(att, message)}
                onRequestFetch={requestAttachmentFetch}
                onCancel={cancelFileTransfer}
                onRetryDownload={retryIncomingFileDownload}
                onSaveFile={saveAttachmentFile}
                onLoadPreview={loadAttachmentPreviewUrl}
                toast={toast}
                meta={inlineMeta}
              />
            ) : (
              <div className="letter letter-text" dir="auto">
                <span className="letter-body">{message.body}</span>
                {inlineMeta}
              </div>
            )}
            <div className="message-hover-actions">
              {!att && (
                <button
                  type="button"
                  className="message-micro-btn"
                  aria-label="复制正文"
                  title="复制正文"
                  onClick={() => void copyPlainBody()}
                >
                  <Icon name={copiedBody ? "check" : "copy"} size={14} />
                </button>
              )}
              <button
                ref={moreMenuBtnRef}
                type="button"
                className="message-micro-btn"
                aria-label="更多消息操作"
                title="更多操作"
                onClick={(event) => {
                  if (menuPos) {
                    setMenuPos(null);
                    return;
                  }
                  const rect = event.currentTarget.getBoundingClientRect();
                  setMenuPos({ x: rect.left, y: rect.bottom + 4, anchorEl: event.currentTarget, fromToggle: true });
                }}
              >
                <Icon name="more" size={14} />
              </button>
            </div>
          </div>
          {canRetry && (
            <div className="message-footer-actions">
              <button
                type="button"
                className="quiet-action px-1.5 py-0 text-xs text-clay"
                disabled={retrying}
                onClick={doRetry}
              >
                {retrying ? "重试中…" : "重试"}
              </button>
            </div>
          )}
          {!att && outgoing && message.blocks.length > 0 && (
            <CiphertextPanel blocks={message.blocks} quickCopy={message.status === "local" || canRetry} />
          )}
        </div>
      </div>
      {menuPos && (
        <ContextMenu
          x={menuPos.x}
          y={menuPos.y}
          anchorEl={menuPos.anchorEl}
          toggleTrigger={Boolean(menuPos.fromToggle)}
          items={menuItems}
          label="消息操作"
          onClose={() => setMenuPos(null)}
        />
      )}
    </article>
  );
}
