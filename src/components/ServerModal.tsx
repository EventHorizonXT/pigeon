// 服务器连接弹窗：地址、连接/断开、说明
import React, { useState } from "react";
import { useStore } from "../lib/store";
import { normalizeRelayUrl } from "../lib/relay";
import { Field, Icon, Modal, inputCls, primaryBtnCls, secondaryBtnCls } from "./common";

export default function ServerModal({ onClose }: { onClose: () => void }) {
  const { relayUrl, relayStatus, relayServerName, connectRelay, disconnectRelay, toast } = useStore();
  const [url, setUrl] = useState(relayUrl);
  const [busy, setBusy] = useState(false);

  const online = relayStatus === "online";

  async function doConnect() {
    setBusy(true);
    try {
      const normalized = normalizeRelayUrl(url);
      setUrl(normalized);
      connectRelay(normalized);
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ""), "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="经典中继服务器" onClose={onClose} width={480}>
      <form className="flex flex-col gap-4" onSubmit={(event) => {
        event.preventDefault();
        if (!busy && !online && relayStatus !== "connecting" && url.trim()) void doConnect();
      }}>
        <div
          className={
            "flex items-center gap-2 rounded-lg px-4 py-3 text-[13px] " +
            (online
              ? "bg-sage text-safe"
              : relayStatus === "connecting"
                ? "bg-peach text-clay"
                : "bg-linen text-body")
          }
        >
          <span className="dot" data-status={relayStatus} />
          {online
            ? `已连接：${relayServerName || relayUrl}`
            : relayStatus === "connecting"
              ? "正在连接…"
              : "未连接服务器"}
        </div>

        <Field label="中继服务器地址" hint="例如 pigeon.example.com 或 ws://192.168.1.10:7347（自部署，见 pigeon-relay）">
          <input
            className={inputCls}
            autoComplete="off"
            autoCapitalize="none"
            inputMode="url"
            spellCheck={false}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="ws://localhost:7347"
            disabled={online || relayStatus === "connecting"}
          />
        </Field>

        {online || relayStatus === "connecting" ? (
          <button type="button" className={secondaryBtnCls + " justify-center text-danger hover:bg-blush"} onClick={disconnectRelay}>
            {online ? "断开连接" : "取消连接"}
          </button>
        ) : (
          <button type="submit" className={primaryBtnCls + " justify-center"} disabled={busy || !url.trim()}>
            <Icon name="globe" size={15} />
            连接中继
          </button>
        )}

        <div className="rounded-lg bg-linen px-4 py-3 text-[12px] leading-5 text-body ring-1 ring-line">
          <p className="mb-1 font-medium text-body">经典中继如何传递消息？</p>
          经典中继按指纹转发密文，支持私聊和群组。对方离线时，节点可暂存密文 7 天。只有通信双方能解密消息。
          <p className="mt-2">密鸽用指纹标识身份，通过私钥签名登录。你可以连接信任的自建中继，也可以离线复制粘贴密文块。</p>
        </div>
      </form>
    </Modal>
  );
}
