import React, { useEffect, useRef, useState } from "react";
import { formatTime, type FileTransferState, type Message } from "../lib/types";
import { useStore } from "../lib/store";
import {
  formatFileSize,
  isImageMime,
  parseAttachmentMessage,
  type AttachmentDescriptor,
} from "../lib/fileTransfer";
import { tauri } from "../lib/db";
import { loadAttachmentBlobUrl, saveBinaryAttachment } from "../lib/platform";
import { CopyButton, Icon, Modal } from "./common";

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
        <button className="cipher-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <Icon name="key" size={14} />
          密文块（{blocks.length}）
          <Icon name="chevronDown" size={13} className={open ? "rotate-180" : ""} />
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
                  <span className="font-mono text-xs text-body">{index + 1} / {blocks.length}</span>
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
  onCancel,
  toast,
}: {
  att: AttachmentDescriptor;
  transfer?: FileTransferState;
  onCancel?: (fileId: string) => void;
  toast?: (text: string, kind?: "info" | "success" | "error") => void;
}) {
  const [diskReady, setDiskReady] = useState(false);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [lightboxOpen, setLightboxOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const isImage = isImageMime(att.mime, att.name);

  const inProgress = transfer?.status === "sending" || transfer?.status === "receiving";
  const failed = transfer?.status === "error" || transfer?.status === "cancelled";
  const ready = transfer?.status === "ready" || (!transfer && diskReady);

  useEffect(() => {
    if (transfer && transfer.status !== "ready") return;
    let alive = true;
    tauri
      .attachmentInfo(att.fileId)
      .then((info) => {
        if (alive && info.exists) setDiskReady(true);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [att.fileId, transfer?.status]);

  useEffect(() => {
    if (!isImage || !ready) return;
    let alive = true;
    let createdUrl: string | null = null;
    loadAttachmentBlobUrl(att.fileId, att.mime)
      .then((url) => {
        if (!alive) {
          if (url) URL.revokeObjectURL(url);
          return;
        }
        createdUrl = url;
        setPreviewUrl(url);
      })
      .catch(() => {});
    return () => {
      alive = false;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [att.fileId, att.mime, isImage, ready]);

  async function handleSave() {
    if (saving) return;
    setSaving(true);
    try {
      const saved = await saveBinaryAttachment(att.fileId, att.name, att.mime);
      if (saved) toast?.(`已保存文件：${saved}`, "success");
    } catch (e) {
      toast?.(`保存文件失败：${e instanceof Error ? e.message : String(e)}`, "error");
    } finally {
      setSaving(false);
    }
  }

  const completed = transfer?.completedChunks ?? 0;
  const total = Math.max(1, transfer?.totalChunks ?? att.totalChunks);
  const pct = Math.min(100, Math.round((completed / total) * 100));

  return (
    <div className="letter attachment-letter">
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
        {transfer?.status === "sending" && onCancel && (
          <button
            type="button"
            className="quiet-action shrink-0 text-clay"
            onClick={() => onCancel(att.fileId)}
          >
            取消
          </button>
        )}
      </div>

      {inProgress && (
        <div className="attachment-progress-wrap" role="status" aria-live="polite">
          <div className="attachment-progress">
            <div className="attachment-progress-bar" style={{ width: `${pct}%` }} />
          </div>
          <div className="mt-1 flex items-center justify-between text-[11px] text-muted">
            <span>{transfer.status === "sending" ? "端到端加密上传中" : "正在流式接收并校验分片"}</span>
            <span className="font-mono">{completed}/{total} · {pct}%</span>
          </div>
        </div>
      )}

      {failed && (
        <p className="mt-2 text-xs text-danger">
          {transfer?.error || (transfer?.status === "cancelled" ? "文件发送已取消" : "文件传输失败")}
        </p>
      )}

      {!inProgress && !failed && !ready && (
        <p className="mt-2 text-xs text-muted">等待接收完整分片，或本地附件已清理。</p>
      )}

      {att.caption && <p className="attachment-caption" dir="auto">{att.caption}</p>}

      {lightboxOpen && previewUrl && (
        <Modal title={att.name} width={780} onClose={() => setLightboxOpen(false)}>
          <div className="flex flex-col items-center gap-4">
            <img src={previewUrl} alt={att.name} className="attachment-lightbox-img" />
            <div className="flex w-full flex-wrap items-center justify-between gap-2 text-xs text-muted">
              <span>{formatFileSize(att.size)} · SHA-256 {att.sha256.slice(0, 16)}…</span>
              <button
                type="button"
                className="button primary"
                disabled={saving}
                onClick={() => void handleSave()}
              >
                <Icon name="download" size={15} />
                {saving ? "保存中…" : "保存图片"}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

const delivery: Record<Message["status"], { label: string; title: string; icon: string; tone?: string }> = {
  sending: { label: "发送中…", title: "正在等待房间节点确认", icon: "refresh" },
  sent: { label: "已发送", title: "密文已由节点确认并投递", icon: "check" },
  queued: { label: "排队中", title: "节点已确认暂存密文，等待对方上线", icon: "inbox" },
  partial: { label: "部分送达", title: "部分成员队列已满，可点击重试", icon: "alert", tone: "text-clay" },
  failed: { label: "发送失败", title: "节点未确认或网络错误，可重试或复制密文块", icon: "alert", tone: "text-danger" },
  local: { label: "已加密，未发送", title: "请复制密文发给对方", icon: "lock" },
};

export default function MessageBubble({ message, sender }: { message: Message; sender?: string | null }) {
  const { retryMessage, toast, fileTransfers, cancelFileTransfer } = useStore();
  const [retrying, setRetrying] = useState(false);
  const outgoing = message.direction === "out";
  const att = parseAttachmentMessage(message.body);
  const status = att && message.status === "local"
    ? { label: "已导出密文文件", title: "已生成离线 .pigeon-file 密文文件，可通过任意渠道发给对方", icon: "lock" }
    : (delivery[message.status] ?? delivery.local);
  const canRetry = !att && outgoing && (message.status === "failed" || message.status === "partial") && message.blocks.length > 0;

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

  return (
    <article className="message" data-direction={message.direction}>
      {sender && <h3 className="mb-1 text-[13px] font-medium text-body">{sender}</h3>}
      {att ? (
        <AttachmentCard
          att={att}
          transfer={fileTransfers?.[att.fileId]}
          onCancel={cancelFileTransfer}
          toast={toast}
        />
      ) : (
        <p className="letter" dir="auto">{message.body}</p>
      )}
      <div className="message-meta">
        <time dateTime={new Date(message.createdAt).toISOString()}>{formatTime(message.createdAt)}</time>
        {outgoing ? (
          <>
            <span className={status.tone} title={status.title}>
              <Icon name={status.icon} size={13} />
              {status.label}
            </span>
            {canRetry && (
              <button
                type="button"
                className="quiet-action ml-1 px-1.5 py-0 text-xs text-clay"
                disabled={retrying}
                onClick={doRetry}
              >
                {retrying ? "重试中…" : "重试"}
              </button>
            )}
          </>
        ) : message.signatureOk ? (
          <span className="trust-stamp" title="签名验证通过"><Icon name="verified" size={14} />已验签</span>
        ) : (
          <span className="text-clay" title="无法验证发送者签名"><Icon name="alert" size={14} />未验签</span>
        )}
      </div>
      {!att && outgoing && message.blocks.length > 0 && (
        <CiphertextPanel blocks={message.blocks} quickCopy={message.status === "local" || canRetry} />
      )}
    </article>
  );
}
