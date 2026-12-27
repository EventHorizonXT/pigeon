// 群组成员抽屉：成员列表（在线状态）、邀请联系人、退群
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups, type Group } from "../lib/types";
import { Avatar, ConfirmDialog, Icon, Modal, secondaryBtnCls, useMediaQuery } from "./common";
import { RoomInfo } from "./RoomWaitingView";

export default function GroupDetail({
  group,
  suspended = false,
  onClose,
}: {
  group: Group;
  suspended?: boolean;
  onClose: () => void;
}) {
  const { identity, contacts, onlineFprs, addGroupMember, leaveGroup, toast, setView, endpointForGroup } = useStore();
  const [inviting, setInviting] = useState(false);
  const [confirmLeave, setConfirmLeave] = useState(false);
  const [roomSubModalOpen, setRoomSubModalOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const wideInspector = useMediaQuery("(min-width: 1200px)");

  const endpoint = endpointForGroup(group.id);
  const archived = !endpoint && group.id.startsWith("sr_");
  const myFpr = identity?.fingerprint ?? "";
  const isMember = !archived && group.members.includes(myFpr);
  // 可邀请：有指纹且不在群里的联系人
  const invitable = contacts.filter((c) => c.fingerprint && !group.members.includes(c.fingerprint));
  const memberName = (fpr: string) => {
    if (fpr === myFpr) return `${identity?.name ?? "我"}（我）`;
    return contacts.find((c) => c.fingerprint === fpr)?.name ?? `联系人 ${fpr.slice(0, 8)}`;
  };

  async function invite(contactId: number) {
    setBusy(true);
    try {
      await addGroupMember(group.id, contactId);
      toast("已发送邀请", "success");
      setInviting(false);
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setBusy(false);
    }
  }

  const bodyContent = (
    <>
      {endpoint ? <RoomInfo endpoint={endpoint} primaryInvite={!wideInspector} onRemoved={onClose} onSubModalOpenChange={setRoomSubModalOpen} /> : (
        <>
          <div className="flex flex-col items-center gap-2 py-2">
            <Avatar name={group.name} size={54} group />
            <div className="text-[1.0625rem] font-semibold text-ink">{group.name}</div>
            <div className="text-[0.75rem] text-muted tabular-nums">{group.members.length} 位成员</div>
          </div>

          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[0.8125rem] font-medium text-body">成员</span>
              {isMember && (
                <button type="button" className="quiet-action text-[0.75rem] font-medium text-clay hover:text-ink" onClick={() => setInviting(!inviting)}>
                  {inviting ? "取消邀请" : "+ 邀请联系人"}
                </button>
              )}
            </div>

            {inviting && (
              <div className="mb-2 max-h-40 overflow-y-auto rounded-lg bg-surface p-1.5 ring-1 ring-line">
                {invitable.length === 0 ? (
                  <p className="py-3 text-center text-[0.75rem] text-muted">没有可邀请的联系人</p>
                ) : (
                  invitable.map((c) => (
                    <button
                      type="button"
                      key={c.id}
                      className="touch-target-row flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left hover:bg-fold"
                      disabled={busy}
                      onClick={() => invite(c.id)}
                    >
                      <Avatar name={c.name} size={28} />
                      <span className="min-w-0 flex-1 truncate text-[0.8125rem] text-ink">{c.name}</span>
                      <span className="text-[0.75rem] text-clay">邀请</span>
                    </button>
                  ))
                )}
              </div>
            )}

            <div className="overflow-hidden rounded-xl bg-surface ring-1 ring-line">
              {group.members.map((fpr) => {
                const isMemberOnline = !archived && onlineFprs.includes(fpr);
                return (
                  <div key={fpr} className="flex items-center gap-2.5 border-b border-line px-3 py-2.5 last:border-0">
                    <div className="relative">
                      <Avatar name={memberName(fpr)} size={32} />
                      {isMemberOnline && (
                        <span
                          className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-[var(--surface-elevated)] bg-online"
                          aria-hidden="true"
                        />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-[0.8125rem] font-medium text-ink">{memberName(fpr)}</span>
                        {!archived && (
                          <span
                            className={`inline-flex shrink-0 items-center gap-1 text-[0.75rem] ${isMemberOnline ? "text-safe" : "text-muted"}`}
                            aria-label={`${memberName(fpr)} ${isMemberOnline ? "在线" : "离线"}`}
                          >
                            <span className="dot" data-status={isMemberOnline ? "online" : "disconnected"} aria-hidden="true" />
                            <span>{isMemberOnline ? "在线" : "离线"}</span>
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-xs text-muted">{fingerprintGroups(fpr)}</div>
                    </div>
                    {fpr === group.creator && (
                      <span className="role-badge role-owner">群主</span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </>
      )}
      <p className="mt-4 rounded-xl bg-surface px-4 py-3 text-[0.75rem] leading-5 text-body ring-1 ring-line">
        密鸽使用多收件人加密，将消息加密给每位成员。中继仅能看到成员列表，只能转发密文。
      </p>
    </>
  );

  const footerContent = !endpoint && isMember ? (
    <button type="button" className={secondaryBtnCls + " w-full justify-center text-danger hover:bg-blush"} onClick={() => setConfirmLeave(true)}>
      <Icon name="trash" size={15} />
      退出群组
    </button>
  ) : null;

  const confirmModal = confirmLeave && (
    <ConfirmDialog
      title="退出群组？"
      description={`退出「${group.name}」后，你将不再收到这个群组的消息。`}
      action="退出群组"
      suspended={suspended}
      onConfirm={async () => {
        await leaveGroup(group.id);
        onClose();
        setView((v) => (v?.type === "group" && v.groupId === group.id ? null : v));
      }}
      onClose={() => setConfirmLeave(false)}
    />
  );

  if (wideInspector) {
    return (
      <aside className="inspector" aria-label="群组信息">
        <header className="inspector-heading">
          <h2>群组信息</h2>
          <button type="button" className="icon-button" aria-label="关闭群组信息" onClick={onClose}>
            <Icon name="x" />
          </button>
        </header>
        <div className="inspector-body">{bodyContent}</div>
        {footerContent && <footer className="inspector-footer">{footerContent}</footer>}
        {confirmModal}
      </aside>
    );
  }

  return (
    <>
      <Modal title="群组信息" onClose={onClose} drawer suspended={suspended || confirmLeave || roomSubModalOpen} width={430}>
        <div className="sheet-body">{bodyContent}</div>
        {footerContent && <div className="sheet-footer">{footerContent}</div>}
      </Modal>
      {confirmModal}
    </>
  );
}
