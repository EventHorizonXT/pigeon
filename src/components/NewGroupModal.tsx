// 新建群组弹窗：群名 + 从联系人中选择成员
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { Avatar, Field, Icon, Modal, primaryBtnCls } from "./common";
import ServerModal from "./ServerModal";

export default function NewGroupModal({ onClose }: { onClose: () => void }) {
  const { contacts, createGroup, relayStatus } = useStore();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [showServer, setShowServer] = useState(false);

  const candidates = contacts.filter((c) => c.fingerprint);
  const canCreate = !busy && relayStatus === "online" && !!name.trim() && selected.size > 0;

  function toggle(id: number) {
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function submit() {
    setError("");
    if (!name.trim()) return setError("请输入群名称");
    if (selected.size === 0) return setError("请至少选择一位成员");
    setBusy(true);
    try {
      await createGroup(name.trim(), [...selected]);
      onClose();
      // 群状态由服务器回推，稍后提示
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="新建经典中继群组" onClose={onClose} dismissible={!busy} width={440}>
      <form className="flex flex-col gap-4" onSubmit={(event) => {
        event.preventDefault();
        if (canCreate) void submit();
      }}>
        {relayStatus !== "online" && (
          <p className="rounded-lg bg-peach px-3 py-2 text-[13px] text-clay">
            请先连接经典中继，再创建群组。
            <button type="button" className="quiet-action underline" onClick={() => setShowServer(true)}>连接中继</button>
          </p>
        )}
        <Field label="群名称">
          <input
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="例如：项目协作"
          />
        </Field>
        <div>
          <span className="mb-1.5 block text-[13px] font-medium text-body">
            选择成员（{selected.size} 人）
          </span>
          {candidates.length === 0 ? (
            <p className="rounded-lg bg-linen px-3 py-4 text-center text-[13px] text-muted">
              还没有带指纹的联系人，请先添加联系人
            </p>
          ) : (
            <div className="max-h-52 overflow-y-auto rounded-lg ring-1 ring-line">
              {candidates.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-left hover:bg-linen"
                  aria-pressed={selected.has(c.id)}
                  onClick={() => toggle(c.id)}
                >
                  <Avatar name={c.name} size={30} />
                  <span className="min-w-0 flex-1 truncate text-[13px] text-ink">{c.name}</span>
                  <span
                    className={
                      "flex h-4 w-4 items-center justify-center rounded border " +
                      (selected.has(c.id) ? "border-clay bg-clay text-white" : "border-line")
                    }
                  >
                    {selected.has(c.id) && <Icon name="check" size={10} />}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" className={primaryBtnCls + " justify-center"} disabled={!canCreate}>
          {busy ? "创建中…" : "创建群组"}
        </button>
      </form>
      {showServer && <ServerModal onClose={() => setShowServer(false)} />}
    </Modal>
  );
}
