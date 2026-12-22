// 聊天视图：私聊（联系人）与群聊统一组件
// 头部、消息列表（日期分隔、传输中横幅）、粘贴接收、加密发送（网络直投 / 密文块回退）
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useStore, type ReceiveReport } from "../lib/store";
import { formatDate, type Contact, type Group, type Message } from "../lib/types";
import { Avatar, BackButton, Icon, PigeonIcon, roomStatusLabel, transportLabel } from "./common";
import { InviteButton } from "./RoomWaitingView";
import { parseContactBundle } from "../lib/km";
import MessageBubble from "./MessageBubble";
import { pasteText } from "../lib/platform";
import ContactDetail from "./ContactDetail";
import GroupDetail from "./GroupDetail";

function PartialBanner({ contactId, groupId }: { contactId: number | null; groupId: string | null }) {
  const { partials, clearPartial } = useStore();
  const mine = partials.filter((p) => p.contextContactId === (groupId ? null : contactId));
  if (mine.length === 0) return null;
  return (
    <div className="partials">
      {mine.map((p) => {
        const received = Object.keys(JSON.parse(p.received)).length;
        return (
          <div
            key={p.msgId}
            className="notice flex items-center gap-2"
          >
            <Icon name="inbox" size={15} />
            <span>
              已收到 {received}/{p.total} 块，可分次粘贴剩余密文（{p.msgId}）
            </span>
            <button
              className="quiet-action ml-auto shrink-0"
              onClick={() => clearPartial(p.msgId)}
              title="放弃这条未完成的消息"
            >
              放弃
            </button>
          </div>
        );
      })}
    </div>
  );
}

interface ChatViewProps {
  contact?: Contact;
  group?: Group;
  preferredEndpointId?: string;
  input: string;
  setInput: React.Dispatch<React.SetStateAction<string>>;
}

export default function ChatView({ contact, group, preferredEndpointId, input, setInput }: ChatViewProps) {
  const {
    messages,
    partials,
    contacts,
    sendMessage,
    sendGroupMessage,
    sendFile,
    importOfflineEncryptedFile,
    receivePaste,
    unlocked,
    relayStatus,
    toast,
    identity,
    pqFpr,
    onlineFprs,
    roomRuntimes,
    endpointForGroup,
    endpointForContact,
    endpointsForContact,
    reconnectRoomEndpoint,
    contactSecurity,
    setView,
  } = useStore();

  const list = contact ? messages[String(contact.id)] ?? [] : group ? messages[group.id] ?? [] : [];
  const title = contact ? contact.name : group?.name ?? "";
  const [sending, setSending] = useState(false);
  const [pasting, setPasting] = useState(false);
  const [importingFile, setImportingFile] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [showDetail, setShowDetail] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const offlineInputRef = useRef<HTMLInputElement>(null);
  const dragDepthRef = useRef(0);
  const followLatest = useRef(true);
  const [hasNewMessages, setHasNewMessages] = useState(false);

  const dmEndpoints = contact ? endpointsForContact(contact.id) : [];
  const endpoint = contact ? endpointForContact(contact.id, preferredEndpointId) : group && endpointForGroup(group.id);
  const runtime = endpoint && roomRuntimes[endpoint.id];
  const roomOnline = runtime?.status === "online";
  const transport = runtime?.transport ?? endpoint?.transport;
  const archived = group?.id.startsWith("sr_") && !endpoint;
  // 独立群只走绑定的节点。私聊节点掉线后，Store 会选经典中继或本地密文。
  const relayActive = relayStatus === "online" && (group ? !endpoint && !archived : !!contact?.fingerprint);
  const onNetwork = roomOnline || relayActive;
  const peerOnline = contact?.fingerprint && (roomOnline ? runtime.onlineFprs : onlineFprs).includes(contact.fingerprint);
  const security = useMemo(() => contact && contactSecurity(contact.id), [contact, contacts, contactSecurity, identity]);
  const groupPq = useMemo(() => {
    if (!group) return false;
    const peers = group.members.filter((fpr) => fpr !== identity?.fingerprint);
    return peers.length > 0 && peers.every((fpr) => {
      const peer = contacts.find((candidate) => candidate.fingerprint === fpr);
      return peer && parseContactBundle(peer);
    });
  }, [group, contacts, identity]);
  const pq = !!pqFpr && (group ? groupPq : !!security?.pqFpr);
  const waitingForPeer = !!group && !group.members.some((fpr) => fpr !== identity?.fingerprint);
  const canEncrypt = unlocked && !identity?.revokedAt && (group
    ? onNetwork && !archived && !waitingForPeer
    : !!contact?.publicKey && !security?.revoked);
  const channel = roomOnline ? transportLabel(runtime.transport)
    : relayActive ? "经典中继"
    : group && endpoint ? transportLabel(runtime?.transport ?? endpoint.transport) + " · " + roomStatusLabel[runtime?.status ?? "disconnected"]
    : group && !archived ? "经典中继 · " + roomStatusLabel[relayStatus]
    : "离线密文模式";
  const sendAction = onNetwork || group ? "发送" : "生成密文";
  const visiblePartials = partials.filter((p) => p.contextContactId === (contact?.id ?? null));

  function scrollToLatest() {
    const scroll = scrollRef.current;
    if (scroll) scroll.scrollTop = scroll.scrollHeight;
    followLatest.current = true;
    setHasNewMessages(false);
  }

  const last = list[list.length - 1];
  useEffect(() => {
    if (!last) return;
    if (followLatest.current || last.direction === "out") scrollToLatest();
    else setHasNewMessages(true);
  }, [last?.id, last?.direction]);

  const dateGroups = useMemo(() => {
    const groups: { day: string; items: Message[] }[] = [];
    for (const m of list) {
      const day = formatDate(m.createdAt);
      const lastG = groups[groups.length - 1];
      if (lastG && lastG.day === day) lastG.items.push(m);
      else groups.push({ day, items: [m] });
    }
    return groups;
  }, [list]);

  function senderName(m: Message): string {
    if (m.direction === "out") return identity?.name?.trim() || "我";
    if (group) {
      if (m.senderFpr) {
        const c = contacts.find((x) => x.fingerprint === m.senderFpr);
        if (c) return c.name;
        return `联系人 ${m.senderFpr.slice(0, 8)}`;
      }
      return "成员";
    }
    return contact?.name ?? "对方";
  }

  async function doSend() {
    const text = input.trim();
    if (!text || sending || !canEncrypt) return;
    setSending(true);
    try {
      if (contact) await sendMessage(contact, text, endpoint?.id);
      else if (group) await sendGroupMessage(group, text);
      setInput((draft) => draft === input ? "" : draft);
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setSending(false);
    }
  }

  async function pasteCiphertext(pasted?: string) {
    if (pasting) return;
    setPasting(true);
    try {
      const text = pasted ?? await pasteText();
      if (!text) {
        toast("剪贴板为空或没有读取权限", "error");
        return;
      }
      const report = await receivePaste(text, contact?.id ?? null);
      reportReceive(report, toast);
    } catch (error) {
      toast(error instanceof Error ? error.message : "无法读取密文，请重试", "error");
    } finally {
      setPasting(false);
    }
  }

  async function sendSelectedFiles(files: File[]) {
    if (!files.length || sending) return;
    const offlineCipherFiles = files.filter((f) => f.name.toLowerCase().endsWith(".pigeon-file"));
    const normalFiles = files.filter((f) => !f.name.toLowerCase().endsWith(".pigeon-file"));

    if (offlineCipherFiles.length > 0 && unlocked) {
      setImportingFile(true);
      try {
        for (const f of offlineCipherFiles) {
          await importOfflineEncryptedFile(f, contact?.id ?? null);
        }
      } catch (e) {
        toast(e instanceof Error ? e.message : String(e), "error");
      } finally {
        setImportingFile(false);
      }
    }

    if (!normalFiles.length) return;
    if (!canEncrypt) {
      toast("当前会话尚未就绪，暂无法加密发送文件", "error");
      return;
    }

    const captionDraft = input.trim();

    setSending(true);
    try {
      let captionUsed = false;
      for (let i = 0; i < normalFiles.length; i++) {
        const res = await sendFile(
          { contact, group, preferredEndpointId: endpoint?.id },
          normalFiles[i],
          { caption: !captionUsed && captionDraft ? captionDraft : undefined },
        );
        // P1-13: 仅在真正发出或导出离线文件后才清空附言，用户取消离线保存对话框时保留输入草稿
        if (res.exportedPath !== null && !captionUsed && captionDraft) {
          captionUsed = true;
          setInput((draft) => (draft === input ? "" : draft));
        }
      }
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setSending(false);
    }
  }

  function onPickFiles(e: React.ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (picked.length) void sendSelectedFiles(picked);
  }

  async function onPickOfflineFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || importingFile) return;
    setImportingFile(true);
    try {
      await importOfflineEncryptedFile(file, contact?.id ?? null);
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setImportingFile(false);
    }
  }

  function onDragEnter(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dragDepthRef.current += 1;
    setDragging(true);
  }

  function onDragOver(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
  }

  function onDragLeave(e: React.DragEvent<HTMLDivElement>) {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragging(false);
  }

  function onDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault();
    dragDepthRef.current = 0;
    setDragging(false);
    const dropped = Array.from(e.dataTransfer?.files ?? []);
    if (dropped.length) void sendSelectedFiles(dropped);
  }

  function onPasteArea(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    const text = e.clipboardData.getData("text");
    if (text.includes("BEGIN PIGEON MESSAGE")) {
      e.preventDefault();
      void pasteCiphertext(text);
    }
  }

  const placeholder = !canEncrypt
    ? waitingForPeer && onNetwork ? "等待其他成员加入…" : "当前无法发送消息"
    : group ? "为所有群成员加密消息…" : "写一条加密消息…";
  const showWarnings = endpoint && !roomOnline;
  const myRoomRole =
    group && endpoint
      ? runtime?.myRole ?? runtime?.members.find((m) => m.fingerprint === identity?.fingerprint)?.role
      : undefined;
  const isRoomAdmin = myRoomRole === "owner" || myRoomRole === "admin";
  const pendingJoinCount = isRoomAdmin ? (runtime?.pendingJoinCount ?? 0) : 0;

  return (
    <div
      className="chat"
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      {dragging && (
        <div className="drop-overlay" aria-live="polite">
          <div className="drop-overlay-card">
            <Icon name="paperclip" size={26} className="text-clay" />
            <p className="text-[16px] font-semibold text-ink">松开以端到端加密发送文件</p>
            <p className="text-[13px] text-muted">流式分片加密传输（受房间存储配额与本机磁盘空间约束）；拖入 .pigeon-file 将自动解密导入</p>
          </div>
        </div>
      )}
      <header className="page-heading">
        <BackButton />
        <button className="chat-title" onClick={() => setShowDetail(true)} title={group ? "群组信息" : "联系人详情"}>
          <span className="relative">
            <Avatar name={title} size={40} group={!!group} />
            {peerOnline && <span className="presence" title="对方在线" />}
          </span>
          <span className="min-w-0 flex-1">
            <span className="flex items-center gap-2">
              <strong className="truncate">{title}</strong>
              {contact?.verified && <span className="trust-stamp"><Icon name="verified" size={14} />已验证</span>}
              {group && <span className="shrink-0 text-xs text-muted">{group.members.length} 位成员</span>}
            </span>
            <span className="chat-channel">
              <span className="dot" data-status={onNetwork ? "online" : runtime?.status ?? "disconnected"} />
              <span className={roomOnline && transport === "http" ? "text-sync" : ""}>{channel}</span>
              {contact && !contact.publicKey ? " · 缺少公钥" : pq
                ? <span className="whitespace-nowrap text-safe"> · 抗量子加密</span>
                : " · 端到端加密"}
            </span>
          </span>
        </button>
        {endpoint && <InviteButton compact endpoint={endpoint} />}
        <button className="icon-button" onClick={() => setShowDetail(true)} aria-label={group ? "群组信息" : "联系人详情"}>
          <Icon name="more" size={21} />
        </button>
      </header>

      <div className="chat-notices" aria-live="polite">
        {pendingJoinCount > 0 && (
          <div className="approval-bar">
            <span>有 {pendingJoinCount} 条入群申请待审批</span>
            <button type="button" className="quiet-action text-clay" onClick={() => setShowDetail(true)}>
              查看审批
            </button>
          </div>
        )}
        {identity?.revokedAt && <p className="notice danger">本身份已吊销，无法发送消息。</p>}
        {security?.revoked && <p className="notice danger">联系人已被吊销（{security.revoked.reason}），无法发送消息。</p>}
        {contact && !contact.publicKey && <p className="notice">请先添加对方的公钥，再加密发送消息。</p>}
        {contact && dmEndpoints.length > 1 && (
          <div className="notice flex flex-wrap items-center justify-between gap-2">
            <span>该联系人绑定了 {dmEndpoints.length} 条私聊线路：</span>
            <select
              aria-label="选择私聊房间线路"
              className="rounded-md border border-line bg-paper px-2 py-1 text-xs text-ink"
              value={endpoint?.id ?? ""}
              onChange={(e) => setView({ type: "chat", contactId: contact.id, endpointId: e.target.value })}
            >
              {dmEndpoints.map((ep) => {
                const st = roomRuntimes[ep.id]?.status ?? "disconnected";
                return (
                  <option key={ep.id} value={ep.id}>
                    {ep.name}（{roomStatusLabel[st]}）
                  </option>
                );
              })}
            </select>
          </div>
        )}
        {group && !groupPq && group.members.length > 1 && (
          <p className="notice">群内包含仅支持经典 PGP 的成员，当前群消息将使用传统 OpenPGP 加密（无抗量子层）。</p>
        )}
        {showWarnings && (
          <div className="notice flex items-center gap-2">
            <span className="flex-1">房间节点{roomStatusLabel[runtime?.status ?? "disconnected"]}。{runtime?.lastError}</span>
            {runtime?.status !== "connecting" && <button className="quiet-action shrink-0" onClick={() => reconnectRoomEndpoint(endpoint.id)}>重连</button>}
          </div>
        )}
        {group && !endpoint && !onNetwork && (
          <p className="notice">{archived ? "节点已移除，可查看本地记录。" : "请在会话列表底部连接经典中继，再发送群消息。"}</p>
        )}
      </div>

      <div
        className="message-scroll"
        ref={scrollRef}
        onScroll={({ currentTarget: el }) => {
          followLatest.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
          if (followLatest.current) setHasNewMessages(false);
        }}
      >
        <div className="message-stream">
          {list.length === 0 && !visiblePartials.length && (
            <div className="empty-chat">
              <PigeonIcon />
              <h2>{group ? "还没有群消息" : "还没有消息"}</h2>
              <p className="prose-copy">
                {group
                  ? waitingForPeer
                    ? endpoint ? "复制邀请链接给其他成员，等他们加入后再发消息。" : "在群组信息中邀请联系人，等他们加入后再发消息。"
                    : "密鸽会为每位成员加密群消息。"
                  : onNetwork
                    ? "在下方写下第一条消息，密鸽会在本机加密后发送。"
                    : "生成密文后，复制并发给对方。收到回复时，点击「粘贴密文」。"}
              </p>
            </div>
          )}
          {dateGroups.map(({ day, items }) => (
            <section key={day}>
              <h2 className="day-rule">{day}</h2>
              {items.map((message) => <MessageBubble key={message.id} message={message} sender={senderName(message)} />)}
            </section>
          ))}
        </div>
      </div>

      {hasNewMessages && (
        <button className="quiet-action mx-auto mb-2 bg-peach text-clay" onClick={scrollToLatest}>
          <Icon name="chevronDown" size={16} />查看新消息
        </button>
      )}
      <PartialBanner contactId={contact?.id ?? null} groupId={group?.id ?? null} />
      <div className="composer">
        <textarea
          aria-label="消息"
          rows={2}
          placeholder={placeholder}
          value={input}
          disabled={!canEncrypt}
          onChange={(e) => setInput(e.target.value)}
          onPaste={onPasteArea}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing && e.keyCode !== 229
                && (!window.matchMedia?.("(pointer: coarse)").matches || e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              void doSend();
            }
          }}
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1">
            <button
              type="button"
              className="quiet-action"
              onClick={() => fileInputRef.current?.click()}
              disabled={!canEncrypt || sending}
              title="选择文件或图片端到端加密发送（流式分片传输）"
            >
              <Icon name="paperclip" size={16} />发送文件
            </button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              hidden
              aria-label="选择要加密发送的文件"
              onChange={onPickFiles}
            />
            <button className="quiet-action" onClick={() => void pasteCiphertext()} disabled={pasting || !unlocked} title="从剪贴板读取密文块">
              <Icon name="paste" size={16} />{pasting ? "读取中…" : "粘贴密文"}
            </button>
            <button
              type="button"
              className="quiet-action"
              onClick={() => offlineInputRef.current?.click()}
              disabled={importingFile || !unlocked}
              title="导入 .pigeon-file 离线加密文件"
            >
              <Icon name="upload" size={16} />{importingFile ? "导入中…" : "导入密文文件"}
            </button>
            <input
              ref={offlineInputRef}
              type="file"
              accept=".pigeon-file,.json"
              hidden
              aria-label="导入离线密文文件"
              onChange={onPickOfflineFile}
            />
          </div>
          {canEncrypt && <span className="composer-hint ml-auto mr-2 text-xs text-muted">Enter {sendAction} · Shift + Enter 换行</span>}
          <button className="button primary ml-auto sm:ml-0" onClick={doSend} disabled={!canEncrypt || sending || !input.trim()}>
            <Icon name={onNetwork || group ? "send" : "lock"} size={16} />{sending ? "加密中…" : sendAction}
          </button>
        </div>
      </div>

      {showDetail && contact && <ContactDetail contact={contact} onClose={() => setShowDetail(false)} />}
      {showDetail && group && <GroupDetail group={group} onClose={() => setShowDetail(false)} />}
    </div>
  );
}

// 接收结果统一提示
export function reportReceive(r: ReceiveReport, toast: (t: string, k?: "info" | "success" | "error") => void) {
  if (r.noBlocks) {
    toast("没有检测到密鸽密文块", "error");
    return;
  }
  const details = [...r.errors];
  for (const p of r.progress) {
    const parts: string[] = [`消息 ${p.msgId}：已收 ${p.have}/${p.total} 块`];
    if (p.missing.length) parts.push(`缺块 ${p.missing.join("、")}`);
    if (p.corrupt.length) parts.push(`损坏 ${p.corrupt.join("、")}（需对方重发）`);
    details.push(parts.join("，"));
  }
  if (r.duplicates > 0) details.push(`${r.duplicates} 条消息此前已收到，已忽略`);
  if (r.addedCount > 0) details.push(`成功接收并解密 ${r.addedCount} 条消息`);
  if (details.length) toast(details.join("。"), r.errors.length ? "error" : r.addedCount ? "success" : "info");
}
