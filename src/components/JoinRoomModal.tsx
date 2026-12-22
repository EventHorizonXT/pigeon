import React, { useState } from "react";
import { useStore } from "../lib/store";
import { parseRoomInvite, type ParsedRoomInvite } from "../lib/roomInvite";
import type { RoomHealthInfo } from "../lib/types";
import { Field, Icon, Modal, transportLabel } from "./common";

interface JoinRoomProps {
  initial?: Partial<ParsedRoomInvite> & { note?: string };
  onClose: () => void;
}

export default function JoinRoomModal({ initial = {}, onClose }: JoinRoomProps) {
  const { probeRoom, joinRoomEndpoint } = useStore();
  const [address, setAddress] = useState(initial.url ?? "");
  const [secret, setSecret] = useState(initial.secret ?? "");
  const [alias, setAlias] = useState(initial.name ?? "");
  const [note, setNote] = useState(initial.note ?? "");
  const [expectedPeerFpr, setExpectedPeerFpr] = useState(initial.peer ?? "");
  const [inviteUrl, setInviteUrl] = useState(initial.url ?? "");
  const [preview, setPreview] = useState<RoomHealthInfo>();
  const [busy, setBusy] = useState<"probe" | "join" | null>(null);
  const [error, setError] = useState("");

  function changeAddress(value: string) {
    setPreview(undefined);
    setError("");
    if (/^pigeon:\/\/room\?/i.test(value.trim())) {
      setAlias("");
      setSecret("");
      setExpectedPeerFpr("");
      setInviteUrl("");
      try {
        const invite = parseRoomInvite(value);
        setAddress(invite.url);
        setInviteUrl(invite.url);
        setAlias(invite.name);
        setSecret(invite.secret);
        setExpectedPeerFpr(invite.peer ?? "");
        return;
      } catch (err) {
        setError((err as Error).message);
      }
    } else if (inviteUrl && value !== inviteUrl) {
      setInviteUrl("");
      setAlias("");
      setSecret("");
      setExpectedPeerFpr("");
    }
    setAddress(value);
  }

  async function connect(action: "probe" | "join") {
    if (busy || !address.trim()) return;
    setBusy(action);
    setError("");
    if (action === "probe") setPreview(undefined);
    try {
      if (/^[a-z][\w+.-]*:\/\//i.test(address.trim()) && !/^(?:https?|wss?|pigeon):\/\//i.test(address.trim())) {
        throw new Error("请粘贴密鸽邀请链接，或填写 HTTP(S)、WS(S) 房间地址。");
      }
      if (/^pigeon:\/\//i.test(address.trim()) && !/^pigeon:\/\/room\?/i.test(address.trim())) {
        throw new Error("邀请链接应以 pigeon://room? 开头，请重新复制。");
      }
      const parsedInvite = parseRoomInvite(address);
      const url = parsedInvite.url;
      setAddress(url);
      if (action === "probe") {
        setPreview(await probeRoom(url));
      } else {
        await joinRoomEndpoint({
          url,
          secret,
          alias,
          expectedPeerFpr: parsedInvite.peer || expectedPeerFpr || undefined,
          note: note.trim() || undefined,
        });
        onClose();
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setError(
        /fetch|network|load failed|unexpected token/i.test(message)
          ? "无法访问密鸽房间，请检查节点地址和网络后重试。"
          : message,
      );
    } finally {
      setBusy(null);
    }
  }

  const transport = preview?.transports.includes("ws") ? "ws" : "http";
  const showNote = !preview || preview.mode === "group";
  return (
    <Modal title="加入加密房间" onClose={onClose} dismissible={busy !== "join"} width={500}>
      <form className="flex flex-col gap-4" onSubmit={(event) => { event.preventDefault(); void connect("join"); }}>
        <Field label="邀请链接或房间地址" hint="粘贴邀请链接后，密鸽会自动填入地址和口令。">
          <input
            className="input"
            placeholder="pigeon://room?… 或 https://…"
            value={address}
            autoCapitalize="none"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            readOnly={!!busy}
            onChange={(event) => changeAddress(event.target.value)}
            required
          />
        </Field>
        <Field label={preview?.requiresSecret ? "房间口令（必填）" : "房间口令（如有）"}>
          <input
            type="password"
            className="input font-mono"
            autoComplete="off"
            value={secret}
            required={preview?.requiresSecret}
            readOnly={!!busy}
            onChange={(event) => { setSecret(event.target.value); setError(""); }}
          />
        </Field>
        {showNote && (
          <Field
            label="入群验证附言（可选，最多 120 字）"
            hint={preview?.joinApproval ? "该群聊已开启审批，附言将展示给群管理员用于核验身份。" : "若群聊开启了管理员审批，可填写你是谁以便快速通过。"}
          >
            <input
              className="input"
              maxLength={120}
              placeholder="例如：我是张三，项目组成员"
              value={note}
              readOnly={!!busy}
              onChange={(event) => setNote(event.target.value)}
            />
          </Field>
        )}
        {preview && (
          <div className="room-preview" role="status">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{preview.roomName}</strong>
              {preview.joinApproval && <span className="role-badge role-owner">需管理员审批</span>}
            </div>
            <p>{preview.mode === "dm" ? "私聊，限 2 人" : "群聊"} · {preview.requiresSecret ? "需要口令" : "免口令"}</p>
            <span className="channel" data-transport={transport}>
              <Icon name="globe" size={15} />{transportLabel(transport)}（{transport === "ws" ? "WS 实时" : "HTTP 同步"}）
            </span>
          </div>
        )}
        <p className="hint">加入时，密鸽会用本机私钥签名验证身份，并与房间成员交换公钥。</p>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="button-row">
          <button type="button" className="button secondary" onClick={() => connect("probe")} disabled={!address.trim() || !!busy}>
            <Icon name="globe" size={16} />{busy === "probe" ? "探测中…" : "探测房间"}
          </button>
          <button className="button primary" disabled={!address.trim() || !!busy || (preview?.requiresSecret && !secret.trim())}>
            <Icon name="key" size={16} />{busy === "join" ? "正在验证…" : preview?.joinApproval ? "提交入群申请" : "验证并加入"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
