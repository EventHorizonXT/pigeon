import React, { useLayoutEffect } from "react";
import { createRoot } from "react-dom/client";
import { AppInner } from "../src/App";
import { StoreProvider, useStore } from "../src/lib/store";
import { buildRelayInvite, parseRelayInvite } from "../src/lib/roomInvite";
import { parseAttachmentMessage } from "../src/lib/fileTransfer";
import { tauri } from "../src/lib/db";
import { encryptLocalStringWithSession } from "../src/lib/pqSession";
import { installVisualViewportSync } from "../src/lib/viewport";

// 仅由测试脚本单独编译到内存，生产页面不包含该入口或测试接口。
function Client() {
  const store = useStore();
  useLayoutEffect(() => {
    window.client = store;
    window.rows = () => Object.values(store.messages).flat();
    window.seedHistory = async (count) => {
      const contact = store.contacts[0];
      const start = Date.now() - 86_400_000;
      for (let i = 0; i < count; ++i) {
        const text = "history-row-" + String(i).padStart(3, "0");
        await tauri.messageAdd({
          contactId: contact.id, groupId: null, direction: "in", msgId: text,
          body: await encryptLocalStringWithSession(null, text, "msg"),
          blocks: [], signatureOk: true, status: "sent", senderFpr: contact.fingerprint,
          createdAt: start + i * 1000, channel: "relay",
        });
      }
      await store.refresh();
    };
    window.file = () => window.rows().map((m) => parseAttachmentMessage(m.body)).find(Boolean);
    window.invite = (secret) => buildRelayInvite({
      url: store.relayUrl, secret, inviterFpr: store.identity.fingerprint, bundleHash: store.myBundleHash,
    });
    window.join = (link) => {
      const invite = parseRelayInvite(link);
      store.connectRelay(invite.url, invite.secret, {
        inviterFpr: invite.inviterFpr, expectedBundleHash: invite.bundleHash,
      });
    };
    window.hasOriginal = async () => {
      const att = window.file();
      if (!att) return false;
      const info = await tauri.attachmentInfo(att.storageId || att.fileId);
      return info.exists && info.verified && info.sha256 === att.sha256 && info.plainSize === att.size;
    };
  });
  return <AppInner />;
}

installVisualViewportSync();
createRoot(document.getElementById("root")).render(<StoreProvider><Client /></StoreProvider>);
