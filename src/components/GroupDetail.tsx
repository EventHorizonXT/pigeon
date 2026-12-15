// 群组成员抽屉：成员列表（在线状态）、邀请联系人、退群
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { fingerprintGroups, type Group } from "../lib/types";
import { Avatar, ConfirmDialog, Icon, Modal, primaryBtnCls, secondaryBtnCls } from "./common";
import { RoomInfo } from "./RoomWaitingView";

export default function GroupDetail({ group, onClose }: { group: Group; onClose: () => void }) {
  const { identity, contacts, onlineFprs, addGroupMember, leaveGroup, toast, setView, endpointForGroup } = useStore();
  const [inviting, setInviting] = useState(false);
  const [confirmLeave, setConfirmLeave] = useState(false);
  const [busy, setBusy] = useState(false);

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

  return (
    <Modal title="群组信息" onClose={onClose} drawer width={430}>
      <div className="sheet-body">
        {endpoint ? <RoomInfo endpoint={endpoint} onRemoved={onClose} /> : (
          <>
            <div className="flex flex-col items-center gap-2 py-2">
              <Avatar name={group.name} size={54} group />
              <div className="text-[17px] font-semibold text-ink">{group.name}</div>
              <div className="text-[12px] text-muted">{group.members.length} 位成员</div>
            </div>

            <div className="mt-4">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="text-[13px] font-medium text-body">成员</span>
                {isMember && (
                  <button className="text-[12px] font-medium text-clay hover:text-ink" onClick={() => setInviting(!inviting)}>
                    {inviting ? "取消邀请" : "+ 邀请联系人"}
                  </button>
                )}
              </div>

              {inviting && (
                <div className="mb-2 max-h-40 overflow-y-auto rounded-lg bg-linen p-1.5 ring-1 ring-line">
                  {invitable.length === 0 ? (
                    <p className="py-3 text-center text-[12px] text-muted">没有可邀请的联系人</p>
                  ) : (
                    invitable.map((c) => (
                      <button
                        key={c.id}
                        className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left hover:bg-white"
                        disabled={busy}
                        onClick={() => invite(c.id)}
                      >
                        <Avatar name={c.name} size={28} />
                        <span className="min-w-0 flex-1 truncate text-[13px] text-ink">{c.name}</span>
                        <span className="text-[12px] text-clay">邀请</span>
                      </button>
                    ))
                  )}
                </div>
              )}

              <div className="overflow-hidden rounded-lg ring-1 ring-line">
                {group.members.map((fpr) => (
                  <div key={fpr} className="flex items-center gap-2.5 border-b border-line px-3 py-2.5 last:border-0">
                    <div className="relative">
                      <Avatar name={memberName(fpr)} size={32} />
                      {!archived && onlineFprs.includes(fpr) && (
                        <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-white bg-online" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[13px] font-medium text-ink">{memberName(fpr)}</div>
                      <div className="truncate font-mono text-xs text-muted">{fingerprintGroups(fpr)}</div>
                    </div>
                    {fpr === group.creator && (
                      <span className="rounded bg-peach px-1.5 py-0.5 text-xs font-medium text-clay">群主</span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
        <p className="mt-4 rounded-lg bg-linen px-4 py-3 text-[12px] leading-5 text-body ring-1 ring-line">
          密鸽使用多收件人加密，将消息加密给每位成员。服务器能看到成员列表，只能转发密文。
        </p>
      </div>

      <div className="sheet-footer">
        {!endpoint && isMember && (
          <button className={secondaryBtnCls + " w-full justify-center text-danger hover:bg-blush"} onClick={() => setConfirmLeave(true)}>
            <Icon name="trash" size={15} />
            退出群组
          </button>
        )}
        <button className={primaryBtnCls + " mt-2 w-full"} onClick={onClose}>
          完成
        </button>
      </div>
      {confirmLeave && (
        <ConfirmDialog
          title="退出群组？"
          description={`退出「${group.name}」后，你将不再收到这个群组的消息。`}
          action="确认退出"
          onConfirm={async () => {
            await leaveGroup(group.id);
            onClose();
            setView((v) => (v?.type === "group" && v.groupId === group.id ? null : v));
          }}
          onClose={() => setConfirmLeave(false)}
        />
      )}
    </Modal>
  );
}
