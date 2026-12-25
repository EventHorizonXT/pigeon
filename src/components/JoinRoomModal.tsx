import React, { useId, useState } from "react";
import { useStore } from "../lib/store";
import { normalizeRelayUrl, type RelayHealthInfo } from "../lib/relay";
import { parseRelayInvite, parseRoomInvite, type ParsedRoomInvite } from "../lib/roomInvite";
import type { RoomHealthInfo } from "../lib/types";
import { Field, Icon, Modal, Spinner, transportLabel } from "./common";

interface JoinRoomProps {
  initial?: Partial<ParsedRoomInvite> & { note?: string };
  suspended?: boolean;
  onClose: () => void;
}

export default function JoinRoomModal({ initial = {}, suspended = false, onClose }: JoinRoomProps) {
  const { probeRelay, probeRoom, joinRoomEndpoint, connectRelay } = useStore();
  const formId = useId();
  const [address, setAddress] = useState(initial.url ?? "");
  const [secret, setSecret] = useState(initial.secret ?? "");
  const [alias, setAlias] = useState(initial.name ?? "");
  const [note, setNote] = useState(initial.note ?? "");
  const [expectedPeerFpr, setExpectedPeerFpr] = useState(initial.peer ?? "");
  const [relayInviterFpr, setRelayInviterFpr] = useState("");
  const [relayExpectedBundleHash, setRelayExpectedBundleHash] = useState("");
  const [inviteUrl, setInviteUrl] = useState(initial.url ?? "");
  const [isRelayInvite, setIsRelayInvite] = useState(false);
  const [preview, setPreview] = useState<RoomHealthInfo>();
  const [relayPreview, setRelayPreview] = useState<RelayHealthInfo>();
  const [busy, setBusy] = useState<"probe" | "join" | null>(null);
  const [error, setError] = useState("");

  function changeAddress(value: string) {
    setPreview(undefined);
    setRelayPreview(undefined);
    setError("");
    const trimmed = value.trim();
    if (/^pigeon:\/\/relay\?/i.test(trimmed)) {
      setAlias("");
      setSecret("");
      setExpectedPeerFpr("");
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setInviteUrl("");
      setIsRelayInvite(true);
      try {
        const invite = parseRelayInvite(value);
        setAddress(invite.url);
        setInviteUrl(invite.url);
        setAlias(invite.name);
        setSecret(invite.secret);
        setRelayInviterFpr(invite.inviterFpr ?? "");
        setRelayExpectedBundleHash(invite.bundleHash ?? "");
        return;
      } catch (err) {
        setError((err as Error).message);
      }
    } else if (/^pigeon:\/\/room\?/i.test(trimmed)) {
      setAlias("");
      setSecret("");
      setExpectedPeerFpr("");
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setInviteUrl("");
      setIsRelayInvite(false);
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
      setRelayInviterFpr("");
      setRelayExpectedBundleHash("");
      setIsRelayInvite(false);
    }
    setAddress(value);
  }

  async function connect(action: "probe" | "join") {
    if (busy || !address.trim()) return;
    setBusy(action);
    setError("");
    if (action === "probe") {
      setPreview(undefined);
      setRelayPreview(undefined);
    }
    try {
      const trimmed = address.trim();
      if (/^[a-z][\w+.-]*:\/\//i.test(trimmed) && !/^(?:https?|wss?|pigeon):\/\//i.test(trimmed)) {
        throw new Error("请粘贴密鸽邀请链接，或填写 HTTP(S)、WS(S) 地址。");
      }
      if (/^pigeon:\/\//i.test(trimmed) && !/^pigeon:\/\/(?:room|relay)\?/i.test(trimmed)) {
        throw new Error("邀请链接应以 pigeon://relay? 或 pigeon://room? 开头，请重新复制。");
      }
      const treatAsRelay = isRelayInvite || /^pigeon:\/\/relay\?/i.test(trimmed);
      if (treatAsRelay) {
        const parsedRelay = parseRelayInvite(trimmed);
        setAddress(parsedRelay.url);
        setIsRelayInvite(true);
        if (action === "probe") {
          setRelayPreview(await probeRelay(parsedRelay.url));
        } else {
          const effInviterFpr = parsedRelay.inviterFpr || relayInviterFpr || undefined;
          const effBundleHash = parsedRelay.bundleHash || relayExpectedBundleHash || undefined;
          const relayOpts =
            effInviterFpr || effBundleHash
              ? {
                  ...(effInviterFpr ? { inviterFpr: effInviterFpr } : {}),
                  ...(effBundleHash ? { expectedBundleHash: effBundleHash } : {}),
                }
              : undefined;
          connectRelay(normalizeRelayUrl(parsedRelay.url), secret.trim() || parsedRelay.secret, relayOpts);
          onClose();
        }
        return;
      }
      const parsedInvite = parseRoomInvite(trimmed);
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
          ? isRelayInvite
            ? "无法访问该私人中继，请检查地址和网络后重试。"
            : "无法访问密鸽房间，请检查节点地址和网络后重试。"
          : message,
      );
    } finally {
      setBusy(null);
    }
  }

  const transport = preview?.transports.includes("ws") ? "ws" : "http";
  const showNote = !isRelayInvite && (!preview || preview.mode === "group");
  const isDirty = Boolean(
    (address.trim() && address.trim() !== (initial.url ?? "").trim()) ||
    (secret.trim() && secret.trim() !== (initial.secret ?? "").trim()) ||
    (note.trim() && note.trim() !== (initial.note ?? "").trim()),
  );
  const modalFooter = (
    <div className="button-row">
      <button type="button" className="button secondary" onClick={() => connect("probe")} disabled={!address.trim() || !!busy}>
        {busy === "probe" ? <Spinner /> : <Icon name="globe" size={16} />}
        {busy === "probe" ? "探测中…" : isRelayInvite ? "探测中继" : "探测房间"}
      </button>
      <button
        type="submit"
        form={formId}
        className="button primary"
        disabled={
          !address.trim() ||
          !!busy ||
          (isRelayInvite ? Boolean(relayPreview?.requiresSecret && !secret.trim()) : Boolean(preview?.requiresSecret && !secret.trim()))
        }
      >
        {busy === "join" ? <Spinner /> : <Icon name={isRelayInvite ? "link" : "key"} size={16} />}
        {busy === "join"
          ? isRelayInvite
            ? "正在连接…"
            : "正在验证…"
          : isRelayInvite
            ? "连接私人中继"
            : preview?.joinApproval
              ? "提交入群申请"
              : "验证并加入"}
      </button>
    </div>
  );

  return (
    <Modal
      title={isRelayInvite ? "连接私人中继" : "加入加密房间"}
      onClose={onClose}
      suspended={suspended}
      dismissible={busy !== "join"}
      dirty={isDirty}
      footer={modalFooter}
      width={500}
    >
      <form id={formId} className="flex flex-col gap-4" onSubmit={(event) => { event.preventDefault(); void connect("join"); }}>
        <Field
          label={isRelayInvite ? "邀请链接或中继地址" : "邀请链接或房间地址"}
          hint="支持 pigeon://relay?…（私人中继，推荐）或 pigeon://room?…（独立单房间），粘贴后自动填充。"
        >
          <input
            className="input"
            placeholder="pigeon://relay?… / pigeon://room?… / https://…"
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
        {isRelayInvite && (
          <div className="room-preview" role="status">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{relayPreview?.serverName || alias || "私人中继邀请"}</strong>
              <span className="role-badge role-owner">推荐</span>
            </div>
            <p>
              已识别为私人中继链接{secret.trim() ? "（已自动填入注册口令）" : "（未附带口令）"}
              {relayPreview ? ` · 单群上限 ${relayPreview.limits?.maxGroupMembers ?? 128} 人` : ""}
            </p>
            {relayInviterFpr && (
              <p className="mt-1 font-mono text-xs text-safe">
                邀请人指纹：{relayInviterFpr.slice(0, 12)}…
                {relayExpectedBundleHash ? `（含防篡改摘要 ${relayExpectedBundleHash.slice(0, 8)}…）` : "（未附带防篡改摘要）"}
              </p>
            )}
          </div>
        )}
        <Field
          label={
            isRelayInvite
              ? relayPreview?.requiresSecret
                ? "中继口令 RELAY_SECRET（必填）"
                : "中继口令 RELAY_SECRET（如有）"
              : preview?.requiresSecret
                ? "房间口令（必填）"
                : "房间口令（如有）"
          }
        >
          <input
            type="password"
            className="input font-mono"
            autoComplete="off"
            value={secret}
            required={isRelayInvite ? relayPreview?.requiresSecret : preview?.requiresSecret}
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
        {preview && !isRelayInvite && (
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
        <p className="hint">
          {isRelayInvite
            ? "连接时，密鸽会用本机私钥签名认证身份，1 个私人中继支持全部私聊与多个群组（应用层不限群数，受平台配额约束）。"
            : "加入时，密鸽会用本机私钥签名验证身份，并与房间成员交换公钥。"}
        </p>
        {error && <p className="error" role="alert">{error}</p>}
      </form>
    </Modal>
  );
}
