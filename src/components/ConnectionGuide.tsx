// 连接引导专属组件：首次进入三入口、连接前中继可见元数据说明、连接后下一步引导、四态推导
import React from "react";
import type { RelayStatus } from "../lib/relay";
import { CopyButton, Icon, primaryBtnCls, secondaryBtnCls } from "./common";
import "./connectionGuide.css";

export type RelayDisplayState = RelayStatus | "error";

/** 将 store 的 RelayStatus + relayError 统一映射为 UI 四态（未连接 / 连接中 / 已连接 / 连接失败） */
export function deriveRelayDisplayState(
  relayStatus: RelayStatus,
  relayError: string | null | undefined,
): RelayDisplayState {
  if (relayStatus === "online") return "online";
  if (relayStatus === "connecting") return "connecting";
  return relayError ? "error" : "disconnected";
}

export interface FirstEntryPathsProps {
  compact?: boolean;
  onReceivedInvite: () => void;
  onDeployRelay: () => void;
  onOfflineExchange: () => void;
}

export function FirstEntryPaths({
  compact = false,
  onReceivedInvite,
  onDeployRelay,
  onOfflineExchange,
}: FirstEntryPathsProps) {
  const facts = {
    invite: [
      "适合：已有好友发来的邀请链接",
      "成员与审批：按链接类型（独立房间由房主管理或审批）",
      "换机同步：私人中继需旧机在线批准，独立房间不自动同步",
    ],
    deploy: [
      "适合：长期私聊与多群聊",
      "成员：自己添加好友，群主管理群成员",
      "换机：支持离线暂存与旧机在线批准同步",
    ],
    offline: [
      "适合：零服务器一次性离线交换",
      "成员：双方自行交换公钥与密文",
      "换机：无需中继，自行保管密文或 .pigeon-file",
    ],
  } as const;
  const entries = [
    {
      id: "invite",
      testId: compact ? "sidebar-entry-invite" : "landing-entry-invite",
      icon: "link",
      title: "我有朋友发来的邀请",
      desc: "粘贴邀请链接，自动识别私人中继或一次性独立房间并按链接规则生效",
      accent: true,
      onClick: onReceivedInvite,
      facts: facts.invite,
    },
    {
      id: "deploy",
      testId: compact ? "sidebar-entry-deploy-relay" : "landing-entry-deploy-relay",
      icon: "cloud",
      title: "我来建私人中继",
      desc: "建立长期联系人网络，支持私聊、多群、离线暂存与换机同步",
      accent: false,
      onClick: onDeployRelay,
      facts: facts.deploy,
    },
    {
      id: "offline",
      testId: compact ? "sidebar-entry-offline" : "landing-entry-offline",
      icon: "key",
      title: "先离线发密文",
      desc: "无需服务器，自己交换公钥、密文块或 .pigeon-file 文件",
      accent: false,
      onClick: onOfflineExchange,
      facts: facts.offline,
    },
  ] as const;

  return (
    <>
    <div
      className={compact ? "conn-paths conn-paths--compact" : "conn-paths"}
      role="group"
      aria-label="首次使用方式"
      data-testid={compact ? "sidebar-first-entry-paths" : "landing-first-entry-paths"}
    >
      {entries.map((entry) => (
        <button
          key={entry.id}
          type="button"
          className={entry.accent ? "conn-path-card conn-path-card--accent" : "conn-path-card"}
          data-testid={entry.testId}
          onClick={entry.onClick}
        >
          <span className="conn-path-icon" aria-hidden="true">
            <Icon name={entry.icon} size={17} />
          </span>
          <span className="conn-path-body">
            <span className="conn-path-title">{entry.title}</span>
            <span className="conn-path-desc">{entry.desc}</span>
            {!compact && (
              <span className="conn-path-facts" aria-label="模式说明">
                {entry.facts.map((fact) => <span key={fact}>{fact}</span>)}
              </span>
            )}
          </span>
          <span className="conn-path-arrow" aria-hidden="true">
            <Icon name="chevronDown" size={14} className="-rotate-90" />
          </span>
        </button>
      ))}
    </div>
    <details className="tech-details mt-3 text-left">
      <summary>三种聊天方式有什么区别？</summary>
      <ModeSummary mode="relay" />
      <ModeSummary mode="room" />
      <ModeSummary mode="offline" />
    </details>
    </>
  );
}

export const communicationModes = {
  relay: ["长期联系人网络（私人中继，推荐）", "长期私聊与多群聊，自己添加好友、群主管理群成员。需要私人中继，可离线暂存并在旧机在线批准后同步历史。"],
  room: ["一次性高隔离房间（独立单房间）", "房主管理成员（可开启入群审批），无需共享通讯录。每个房间单独部署，用完可删除，换机不自动同步历史。"],
  offline: ["无服务器离线密文（离线交换）", "双方自行交换公钥，粘贴密文块或传递 .pigeon-file 文件。无需中继，换机需自行保管记录。"],
} as const;

const modeFacts = {
  relay: ["适合场景：长期私聊与多群聊", "成员管理：自己添加好友，群主管理群成员", "中继需求：需要私人中继", "换机支持：支持离线暂存与多设备历史同步（需旧机在线批准）"],
  room: ["适合场景：一次性高隔离房间", "成员管理：房主管理本房间成员（可开启审批）", "中继需求：每个房间独立部署", "换机支持：不自动同步历史，用完可删除"],
  offline: ["适合场景：零服务器离线交换", "成员管理：双方自行交换公钥", "中继需求：完全不需要", "换机支持：自行保管密文块或 .pigeon-file"],
} as const;

export function ModeSummary({ mode }: { mode: keyof typeof communicationModes }) {
  const [title, desc] = communicationModes[mode];
  return (
    <div className="mode-summary">
      <strong>{title}</strong>
      <p>{desc}</p>
      <ul>{modeFacts[mode].map((fact) => <li key={fact}>{fact}</li>)}</ul>
    </div>
  );
}

export function RelayMetadataNotice() {
  return (
    <section
      className="conn-meta-notice"
      aria-label="中继可见元数据说明"
      data-testid="relay-metadata-notice"
    >
      <div className="conn-meta-title">
        <Icon name="shield" size={14} className="text-clay" />
        <span>连接前须知：中继可见的元数据</span>
      </div>
      <ul className="conn-meta-list">
        <li>
          <strong>中继可见：</strong>
          你的网络 IP 与连接时间、注册公钥/指纹（可在下方关闭目录可见性）、收发双方指纹或群 ID、密文体积、排队时间与在线状态。
          查询在线状态时，中继也会收到联系人指纹，包括从独立房间加入通讯录的联系人。
        </li>
        <li>
          <strong>中继不可见：</strong>
          消息正文、图片与文件明文、附件名及本机聊天记录均经端到端加密，中继无法解密。
        </li>
      </ul>
    </section>
  );
}

export interface RelayConnectedGuideProps {
  directoryEnabled: boolean | null;
  fingerprint?: string | null;
  inviteExpanded?: boolean;
  onBrowseDirectory?: () => void;
  onLookupFingerprint?: () => void;
  onInviteFriends?: () => void;
}

export function RelayConnectedGuide({
  directoryEnabled,
  fingerprint,
  inviteExpanded = false,
  onBrowseDirectory,
  onLookupFingerprint,
  onInviteFriends,
}: RelayConnectedGuideProps) {
  const dirClosed = directoryEnabled === false;

  return (
    <section
      className={dirClosed ? "conn-next-guide conn-next-guide--directory-off" : "conn-next-guide"}
      aria-label="连接后下一步引导"
      data-testid="relay-connected-guide"
    >
      <div className="conn-next-head">
        <Icon name={dirClosed ? "key" : "users"} size={15} className={dirClosed ? "text-clay" : "text-safe"} />
        <span>{dirClosed ? "此中继已关闭成员目录，请通过指纹添加好友" : "已连接中继，接下来添加好友或发起群聊"}</span>
      </div>
      <p className="m-0 text-xs text-body">
        {dirClosed
          ? "中继不会公开在线名单。请让好友分享完整指纹后通过「按指纹查找」添加，或主动把你的指纹与邀请链接发给对方。"
          : "你可以直接浏览同中继成员（本机重新核验公钥指纹与抗量子签名），或生成离线二维码/邀请链接发给好友。"}
      </p>
      <div className="conn-next-actions">
        {dirClosed ? (
          <>
            {onLookupFingerprint && (
              <button
                type="button"
                className={primaryBtnCls + " text-xs"}
                data-testid="relay-guide-lookup-btn"
                onClick={onLookupFingerprint}
              >
                <Icon name="search" size={14} />
                按指纹查找
              </button>
            )}
            {fingerprint && (
              <CopyButton text={fingerprint} label="复制我的指纹" title="复制本机完整指纹发给好友" />
            )}
            {onInviteFriends && (
              <button
                type="button"
                className={secondaryBtnCls + " text-xs"}
                data-testid="relay-guide-invite-btn"
                onClick={onInviteFriends}
              >
                <Icon name="link" size={14} />
                {inviteExpanded ? "收起二维码" : "邀请好友"}
              </button>
            )}
          </>
        ) : (
          <>
            {onBrowseDirectory && (
              <button
                type="button"
                className={primaryBtnCls + " text-xs"}
                data-testid="relay-guide-directory-btn"
                onClick={onBrowseDirectory}
              >
                <Icon name="users" size={14} />
                浏览同中继成员
              </button>
            )}
            {onInviteFriends && (
              <button
                type="button"
                className={secondaryBtnCls + " text-xs"}
                data-testid="relay-guide-invite-btn"
                onClick={onInviteFriends}
              >
                <Icon name="link" size={14} />
                {inviteExpanded ? "收起二维码" : "邀请好友"}
              </button>
            )}
            {directoryEnabled === null && onLookupFingerprint && (
              <button
                type="button"
                className="quiet-action text-xs"
                data-testid="relay-guide-lookup-btn"
                onClick={onLookupFingerprint}
              >
                按指纹查找
              </button>
            )}
          </>
        )}
      </div>
    </section>
  );
}
