import React from "react";
import { useStore } from "../lib/store";
import { formatDate, formatTime } from "../lib/types";
import { BackButton, Icon } from "./common";

export default function UnknownView({ onAddContact }: { onAddContact: () => void }) {
  const { messages } = useStore();
  const list = messages.unknown ?? [];

  return (
    <div className="flex h-full min-w-0 flex-col">
      <header className="page-heading">
        <BackButton always />
        <h1>未识别的密文</h1>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto p-5">
        <div className="mx-auto max-w-2xl">
          {list.length > 0 && (
            <div className="notice flex flex-wrap items-center justify-between gap-2">
              <p className="min-w-48 flex-1">消息已解密，但还无法核实发送者。请先通过可信渠道取得对方的公钥。</p>
              <button className="quiet-action text-clay" onClick={onAddContact}>
                <Icon name="userPlus" size={16} />添加联系人
              </button>
            </div>
          )}
          {list.length === 0 && <p className="py-16 text-center text-sm text-muted">目前没有未识别的消息</p>}
          {list.map((message) => (
            <article key={message.id} className="border-b border-line py-5">
              <div className="mb-2 flex items-center gap-2 text-xs text-muted">
                <Icon name="alert" size={15} className="text-clay" />
                未知发送者 · {formatDate(message.createdAt)} {formatTime(message.createdAt)}
              </div>
              <p className="prose-copy whitespace-pre-wrap">{message.body}</p>
            </article>
          ))}
        </div>
      </div>
    </div>
  );
}
