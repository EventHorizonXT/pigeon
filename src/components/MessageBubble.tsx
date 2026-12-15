import React, { useEffect, useRef, useState } from "react";
import { formatTime, type Message } from "../lib/types";
import { useStore } from "../lib/store";
import { CopyButton, Icon } from "./common";

function CiphertextPanel({ blocks, quickCopy }: { blocks: string[]; quickCopy: boolean }) {
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (open) panel.current?.scrollIntoView?.({ block: "nearest" });
  }, [open]);
  return (
    <div className="cipher-panel" ref={panel}>
      <div className="flex flex-wrap items-center justify-end gap-2">
        {quickCopy && <CopyButton text={() => blocks.join("\n\n")} label="复制密文" className="bg-peach text-clay" />}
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

const delivery: Record<Message["status"], { label: string; title: string; icon: string; tone?: string }> = {
  sending: { label: "发送中…", title: "正在等待房间节点确认", icon: "refresh" },
  sent: { label: "已发送", title: "密文已由节点确认并投递", icon: "check" },
  queued: { label: "排队中", title: "节点已确认暂存密文，等待对方上线", icon: "inbox" },
  partial: { label: "部分送达", title: "部分成员队列已满，可点击重试", icon: "alert", tone: "text-clay" },
  failed: { label: "发送失败", title: "节点未确认或网络错误，可重试或复制密文块", icon: "alert", tone: "text-danger" },
  local: { label: "已加密，未发送", title: "请复制密文发给对方", icon: "lock" },
};

export default function MessageBubble({ message, sender }: { message: Message; sender?: string | null }) {
  const { retryMessage, toast } = useStore();
  const [retrying, setRetrying] = useState(false);
  const outgoing = message.direction === "out";
  const status = delivery[message.status] ?? delivery.local;
  const canRetry = outgoing && (message.status === "failed" || message.status === "partial") && message.blocks.length > 0;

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
      <p className="letter" dir="auto">{message.body}</p>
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
      {outgoing && message.blocks.length > 0 && (
        <CiphertextPanel blocks={message.blocks} quickCopy={message.status === "local" || canRetry} />
      )}
    </article>
  );
}
