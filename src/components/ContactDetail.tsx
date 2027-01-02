// 联系人详情侧面板：指纹、安全码、验证状态、公钥导出、删除
import React, { useEffect, useMemo, useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups, type Contact } from "../lib/types";
import { safetyNumber } from "../lib/pgp";
import { safetyNumberV2 } from "../lib/bundle";
import { Avatar, ConfirmDialog, CopyButton, Icon, Modal, secondaryBtnCls, useMediaQuery } from "./common";
import { RoomInfo } from "./RoomWaitingView";
import { saveTextFile } from "../lib/platform";

export default function ContactDetail({
  contact,
  suspended = false,
  onClose,
}: {
  contact: Contact;
  suspended?: boolean;
  onClose: () => void;
}) {
  const {
    identity,
    setContactVerified,
    renameContact,
    deleteContact,
    toast,
    roomEndpoints,
    contacts,
    contactSecurity,
    pqAnchor: myPqAnchor,
  } = useStore();
  const [safety, setSafety] = useState("");
  const [editing, setEditing] = useState(false);
  const [nameDraft, setNameDraft] = useState(contact.name);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [editingEndpointId, setEditingEndpointId] = useState<string | null>(null);
  const wideInspector = useMediaQuery("(min-width: 1200px)");
  const sec = useMemo(() => contactSecurity(contact.id), [contact, contacts, identity, contactSecurity]);
  const endpoints = roomEndpoints.filter((room) => room.mode === "dm" && room.contactId === contact.id);

  useEffect(() => {
    if (!identity || !contact.fingerprint) return;
    let cancelled = false;
    // P1-14: 安全码 v2 绑定稳定 PQ 身份锚 pqAnchor，常规封装预钥轮换不改变已核验安全码
    const calculation = sec.pqAnchor && myPqAnchor
      ? safetyNumberV2(
          { pgpFpr: identity.fingerprint, pqFpr: myPqAnchor },
          { pgpFpr: contact.fingerprint, pqFpr: sec.pqAnchor },
        )
      : safetyNumber(identity.fingerprint, contact.fingerprint);
    calculation.then((value) => { if (!cancelled) setSafety(value); });
    return () => { cancelled = true; };
  }, [identity, contact.fingerprint, sec.pqAnchor, myPqAnchor]);

  async function exportKey() {
    if (!contact.publicKey) return;
    try {
      const path = await saveTextFile(`${contact.name}.asc`, contact.publicKey);
      if (path) toast(`公钥已导出：${path}`, "success");
    } catch (e) {
      toast(`导出公钥失败：${e instanceof Error ? e.message : String(e)}`, "error");
    }
  }

  const bodyContent = (
    <>
      {endpoints.map((room, idx) => (
        <RoomInfo
          key={room.id}
          endpoint={room}
          primaryInvite={!wideInspector && idx === 0 && editingEndpointId === null}
          editDisabled={editingEndpointId !== null && editingEndpointId !== room.id}
          onEditingChange={(ed) => setEditingEndpointId((prev) => (ed ? room.id : prev === room.id ? null : prev))}
          onRemoved={onClose}
        />
      ))}
      {/* 名片 */}
      <div className="flex flex-col items-center gap-2 py-2">
        <Avatar name={contact.name} size={54} />
        {editing ? (
          <div className="flex w-full items-center gap-2 pt-1">
            <input
              className="input text-center text-[0.9375rem] font-semibold"
              value={nameDraft}
              autoFocus
              aria-label="联系人备注名"
              onChange={(e) => setNameDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  renameContact(contact.id, nameDraft.trim() || contact.name);
                  setEditing(false);
                }
              }}
            />
            <button
              type="button"
              className={secondaryBtnCls}
              onClick={() => {
                renameContact(contact.id, nameDraft.trim() || contact.name);
                setEditing(false);
              }}
            >
              保存
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="quiet-action text-[1.0625rem] font-semibold text-ink hover:text-clay"
            onClick={() => setEditing(true)}
            title="重命名联系人"
          >
            {contact.name}<Icon name="edit" size={14} />
          </button>
        )}
      </div>

      {/* 吊销状态 */}
      {sec.revoked && (
        <div className="mt-3 rounded-xl bg-blush px-4 py-3">
          <div className="flex items-center gap-2">
            <Icon name="alert" size={16} className="text-danger" />
            <span className="text-[0.875rem] font-semibold text-danger">该联系人已被吊销</span>
          </div>
          <p className="mt-1 text-[0.75rem] leading-5 text-danger">
            吊销者：{sec.revoked.by.slice(0, 16)}… · 原因：{sec.revoked.reason}。已禁止向其发送消息。
          </p>
        </div>
      )}

      {/* 信任链状态 */}
      {sec.pqFpr && (
        <div
          className={
            "mt-3 rounded-xl border border-line px-4 py-3 text-[0.8125rem] leading-5 " +
            (sec.chain?.ok ? "bg-sage text-safe" : "bg-linen text-body")
          }
        >
          <p>{sec.chain?.ok ? "对方的组织身份已通过核验。请仍与本人比对安全码。" : "暂时无法通过组织确认对方身份，请当面或语音核对安全码。"}</p>
          <details className="tech-details">
            <summary>查看技术细节</summary>
          {sec.chain?.ok ? (
            <>
              <span className="font-semibold">组织信任链有效：</span>
              {sec.chain.org} · 角色 {sec.chain.role}（抗量子双签链）
            </>
          ) : (
            <>
              <span className="font-medium">无组织信任链。</span>
              {sec.chain?.reason ? `（${sec.chain.reason}）` : ""}同级信任请当面比对安全码。
            </>
          )}
          </details>
        </div>
      )}

      {/* 验证状态 */}
      <div
        className={
          "mt-3 rounded-xl border border-line px-4 py-3 " + (contact.verified ? "bg-sage" : "bg-peach")
        }
      >
        <div className="flex items-center gap-2">
          <Icon name={contact.verified ? "shield" : "alert"} size={16} className={contact.verified ? "text-safe" : "text-clay"} />
          <span className={"text-[0.875rem] font-semibold " + (contact.verified ? "text-safe" : "text-clay")}>
            {contact.verified ? "已验证身份" : "尚未验证身份"}
          </span>
        </div>
        <p className="mt-1 text-[0.75rem] leading-5 text-body">
          {contact.verified
            ? "你们已当面比对过安全码。"
            : "与对方当面（或经其他可信渠道）比对下方安全码，确认一致后可标记为已验证。"}
        </p>
        <button
          type="button"
          className={
            "quiet-action mt-2 -ml-2 text-[0.8125rem] font-semibold " +
            (contact.verified ? "text-body hover:text-ink" : "text-clay hover:text-ink")
          }
          onClick={() => setContactVerified(contact.id, !contact.verified)}
        >
          {contact.verified ? "取消验证" : "标记为已验证"}
        </button>
      </div>

      {/* 安全码 */}
      {safety && (
        <div className="mt-4">
          <span className="mb-1.5 block text-[0.8125rem] font-medium text-body">安全码{sec.pqAnchor && myPqAnchor ? " v2" : ""}（双方相同）</span>
          <div className="safety-grid">
            {safety.split(" ").map((g, i) => (
              <span key={i}>{g}</span>
            ))}
          </div>
        </div>
      )}

      <details className="tech-details mt-4">
        <summary>查看技术细节与公钥</summary>
      {/* 指纹 */}
      <div className="mt-5">
        <div className="mb-1.5 flex items-center justify-between">
          <span className="text-[0.8125rem] font-medium text-body">公钥指纹</span>
          {contact.fingerprint && <CopyButton text={contact.fingerprint} label="复制" />}
        </div>
        <div className="rounded-lg bg-surface px-3.5 py-3 font-mono text-[0.8125rem] leading-6 tracking-wide text-body ring-1 ring-line">
          {fingerprintGroups(contact.fingerprint)}
        </div>
      </div>

      {/* 公钥内容 */}
      {contact.publicKey ? (
        <div className="mt-4">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[0.8125rem] font-medium text-body">{sec.pqFpr ? "抗量子密钥束" : "公钥（Armor）"}</span>
            <CopyButton text={contact.publicKey} label="复制" />
          </div>
          <pre className="max-h-32 overflow-y-auto rounded-lg bg-surface px-3 py-2 font-mono text-xs leading-4 text-muted ring-1 ring-line">
            {contact.publicKey}
          </pre>
        </div>
      ) : (
        <div className="mt-4 rounded-lg bg-surface px-4 py-3 text-[0.8125rem] text-body ring-1 ring-line">
          还没有对方的公钥，无法给对方发送加密消息。
        </div>
      )}
      </details>
    </>
  );

  const footerContent = (
    <div className="flex gap-2">
      {contact.publicKey && (
        <button type="button" className={secondaryBtnCls + " flex-1"} onClick={exportKey}>
          <Icon name="download" size={15} />
          导出公钥
        </button>
      )}
      <button type="button" className={secondaryBtnCls + " flex-1 text-danger hover:bg-blush"} onClick={() => setConfirmDelete(true)}>
        <Icon name="trash" size={15} />
        删除联系人
      </button>
    </div>
  );

  const confirmModal = confirmDelete && (
    <ConfirmDialog
      title="删除联系人？"
      description={`将从本机删除「${contact.name}」及与该联系人的私聊记录。此操作无法撤销。`}
      action="删除联系人"
      suspended={suspended}
      onConfirm={async () => { await deleteContact(contact.id); onClose(); }}
      onClose={() => setConfirmDelete(false)}
    />
  );

  if (wideInspector) {
    return (
      <aside className="inspector" aria-label="联系人详情">
        <header className="inspector-heading">
          <h2>联系人详情</h2>
          <button type="button" className="icon-button" aria-label="关闭详情" onClick={onClose}>
            <Icon name="x" />
          </button>
        </header>
        <div className="inspector-body">{bodyContent}</div>
        <footer className="inspector-footer">{footerContent}</footer>
        {confirmModal}
      </aside>
    );
  }

  return (
    <>
      <Modal title="联系人详情" onClose={onClose} drawer suspended={suspended || confirmDelete} width={430}>
        <div className="sheet-body">{bodyContent}</div>
        <div className="sheet-footer">{footerContent}</div>
      </Modal>
      {confirmModal}
    </>
  );
}
