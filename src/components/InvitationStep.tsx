import React, { useEffect, useState } from "react";
import { useStore, type InviteResult } from "../lib/store";
import { safetyNumber } from "../lib/pgp";
import { safetyNumberV2 } from "../lib/bundle";
import { Field, Modal, Spinner } from "./common";

// 仅接收当前连接与当前 socket 代次实际通过核验的联系人，不能以通讯录里恰好存在相同指纹代替本次核验。
export function InvitationStep({
  result,
  onBack,
  onClose,
  onStartChat,
  onRetry,
  suspended,
}: {
  result: InviteResult | null;
  onBack: () => void;
  onClose: () => void;
  onStartChat?: (contactId: number) => void;
  onRetry?: () => void;
  suspended: boolean;
}) {
  const {
    relayStatus,
    relayError,
    relayConnGen,
    relaySocketGen = 0,
    contacts,
    identity,
    pqAnchor,
    contactSecurity,
    setContactVerified,
    setView,
  } = useStore();
  const [code, setCode] = useState("");
  const [name, setName] = useState(result?.contact?.name ?? "");
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [savedOfflineNotice, setSavedOfflineNotice] = useState("");

  const peer = result?.contact;
  const sameLiveSocket = Boolean(
    result &&
      relayStatus === "online" &&
      relayConnGen === result.generation &&
      (result.socketGen === undefined || relaySocketGen === result.socketGen),
  );
  const current =
    peer && sameLiveSocket
      ? contacts.find((c) => c.id === peer.id && c.fingerprint === peer.fingerprint && c.publicKey === peer.publicKey)
      : undefined;
  const security = current ? contactSecurity(current.id) : null;
  const anchor = security?.pqAnchor;
  // I-6: 仅当本次查钥实测验证了完整抗量子密钥束（bundle-v2）时才声明抗量子签名已核验，绝不误用旧本地记录的 anchor
  const verifiedPqThisLookup = result?.verifiedPqBundle === true && Boolean(anchor);

  const disconnectedWhilePending = result === null && relayStatus === "disconnected" && Boolean(relayError);
  const staleAfterResult = Boolean(peer && !current && !savedOfflineNotice);
  const failure = savedOfflineNotice
    ? ""
    : error ||
      result?.error ||
      (disconnectedWhilePending ? relayError ?? "连接已断开，请重试核验。" : "") ||
      (staleAfterResult
        ? "连接已断开、重连或好友密钥已变更，请重新核验。"
        : security?.revoked
          ? "该身份已被吊销，请联系好友确认。"
          : "");
  const canRetry = Boolean(
    onRetry &&
      !savedOfflineNotice &&
      failure &&
      !security?.revoked &&
      result?.retryable !== false,
  );

  useEffect(() => {
    setName(peer?.name ?? "");
    setCode("");
    setChecked(false);
    setError("");
    setSavedOfflineNotice("");
  }, [result?.taskId, peer?.id, peer?.fingerprint, peer?.publicKey]);

  useEffect(() => {
    if (!identity || !peer?.fingerprint || !current) return;
    let active = true;
    const task =
      verifiedPqThisLookup && pqAnchor && anchor
        ? safetyNumberV2({ pgpFpr: identity.fingerprint, pqFpr: pqAnchor }, { pgpFpr: peer.fingerprint, pqFpr: anchor })
        : safetyNumber(identity.fingerprint, peer.fingerprint);
    void task
      .then((value) => {
        if (active) setCode(value);
      })
      .catch(() => {
        if (active) setError("无法生成安全码，请重新连接。");
      });
    return () => {
      active = false;
    };
  }, [identity?.fingerprint, peer?.fingerprint, current?.id, pqAnchor, anchor, verifiedPqThisLookup]);

  async function start() {
    if (busy || !current || !code || !checked || !name.trim() || failure) return;
    setBusy(true);
    setError("");
    try {
      const res = await setContactVerified(current.id, true, {
        contact: current,
        name: name.trim(),
        generation: result!.generation,
        socketGen: result!.socketGen,
      });
      if (res && res.disconnectedAfterSave) {
        setSavedOfflineNotice("已保存联系人并标记为已验证；当前连接已断开，重连后可继续聊天。");
        return;
      }
      if (onStartChat) {
        onStartChat(current.id);
      } else {
        onClose();
        setView({ type: "chat", contactId: current.id });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setError(message ? message.replace(/^Error:\s*/, "") : "未能保存联系人，请重新核验。");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="确认好友名称与安全码"
      width={480}
      onClose={onClose}
      suspended={suspended}
      dismissible={!busy}
      footer={
        savedOfflineNotice ? (
          <div className="button-row">
            <button type="button" className="button primary" onClick={onClose}>
              关闭
            </button>
          </div>
        ) : (
          <div className="button-row">
            <button type="button" className="button secondary" disabled={busy} onClick={onBack}>
              返回
            </button>
            {canRetry ? (
              <button type="button" className="button primary" disabled={busy} onClick={onRetry}>
                重试核验
              </button>
            ) : (
              <button
                type="button"
                className="button primary"
                onClick={() => void start()}
                disabled={busy || !!failure || !current || !checked || !code || !name.trim()}
              >
                开始聊天
              </button>
            )}
          </div>
        )
      }
    >
      {savedOfflineNotice ? (
        <p role="status" className="hint text-safe">
          {savedOfflineNotice}
        </p>
      ) : failure ? (
        <p role="alert" className="error">
          {failure}
        </p>
      ) : !current || !code ? (
        <p role="status">
          <Spinner />
          正在连接并在本机核验好友公钥与签名…
        </p>
      ) : (
        <div className="space-y-3">
          <p className="hint">
            {verifiedPqThisLookup
              ? "公钥指纹与抗量子签名已在本机核验。"
              : "本次仅核验了经典公钥指纹，对方未提供或本次未核验抗量子密钥束。"}
            请当面或通过熟悉的语音通话逐组核对安全码。若不一致，请停止添加并联系好友。
          </p>
          <Field label="好友名称">
            <input className="input" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <div className="safety-grid">
            {code.split(" ").map((digits, i) => (
              <span key={i}>{digits}</span>
            ))}
          </div>
          <label className="confirm-checkbox-row flex items-center gap-2">
            <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
            已与好友核对安全码，标记为已验证
          </label>
        </div>
      )}
    </Modal>
  );
}
