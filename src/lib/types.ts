export type Direction = "out" | "in";
export type MessageChannel = "relay" | "room" | "offline";

export interface Identity {
  name: string;
  email: string;
  publicKey: string;
  privateKey: string;
  fingerprint: string;
  curve: string;
  hasPassphrase: boolean;
  /** v2 抗量子密钥环（口令保护的 JSON；null = v1 旧身份，解锁时懒迁移） */
  pqKeys?: string | null;
  /** 自吊销时间戳（ms；null = 未吊销） */
  revokedAt?: number | null;
  createdAt: number;
}

export interface Contact {
  id: number;
  name: string;
  publicKey: string | null;
  fingerprint: string | null;
  verified: boolean;
  createdAt: number;
}

export interface Message {
  /** 仅供显示的派生结果。原始密文行与附件引用保持不变。 */
  actions?: import("./messageActions").ActionDisplay;
  id: number;
  contactId: number | null;
  /** 群消息时的群 ID */
  groupId: string | null;
  direction: Direction;
  body: string;
  msgId: string;
  blocks: string[];
  signatureOk: boolean;
  /** local（仅本地）| sending（待确认）| sent（已网络投递）| queued（服务端排队）| read（对方已读）| partial（部分送达）| failed（发送失败） */
  status: "local" | "sending" | "sent" | "queued" | "read" | "partial" | "failed";
  /** 网络消息的发送者指纹 */
  senderFpr: string | null;
  /** 持久化传输通道来源："relay" | "room" | "offline" | null（旧版未标记） */
  channel?: MessageChannel | null;
  /** 持久化独立房间端点 ID（用于多端点私聊锁屏/重启后精确路由，非独立房间或旧版为 null） */
  endpointId?: string | null;
  createdAt: number;
}

export interface MessageInsertResult {
  message: Message;
  inserted: boolean;
}

export interface MessageReplaceResult {
  replaced: boolean;
  message: Message | null;
  reason?: string | null;
}

export interface MessageStatusUpdateResult {
  updated: boolean;
  currentStatus: Message["status"] | null;
  reason?: string | null;
}

export interface MessageDeleteResult {
  deleted: boolean;
  reason?: string | null;
}

export type ReplaceDeliveryIntent = "offline_only" | "online_only";

export type ReplaceUndeliveredOutcome =
  | { outcome: "rejected"; reason: string }
  | { outcome: "unknown"; reason: string }
  | { outcome: "committed_interrupted"; reason: string }
  | { outcome: "replaced_sent"; newId: number }
  | { outcome: "replaced_failed"; newId: number; reason: string }
  | { outcome: "replaced_status_pending"; newId: number; reason: string }
  | { outcome: "replaced_offline"; newId: number };

export interface ContactDeleteResult {
  deleted: boolean;
  reason?: string | null;
}

export interface Group {
  id: string;
  name: string;
  creator: string;
  /** 成员指纹列表 */
  members: string[];
  /** 历史导入尚未经中继权威 group_state 确认的群组标记（与群记录同事务原子持久化，P1-03） */
  membershipUnverified?: boolean;
  createdAt: number;
}

export interface PartialMessage {
  msgId: string;
  total: number;
  /** JSON: { "1": "base64...", "3": "..." } */
  received: string;
  /** 接收时所处的会话（用于进度展示归属） */
  contextContactId: number | null;
  createdAt: number;
}

export type PushWebhookKind = "bark" | "ntfy" | "unifiedpush" | "webhook";
export type UpdateDownloadMode = "gh-proxy.com" | "ghproxy.net" | "github";

export function normalizeUpdateDownloadMode(raw: unknown): UpdateDownloadMode {
  if (raw === "ghproxy.net") return "ghproxy.net";
  if (raw === "github" || raw === "direct") return "github";
  return "gh-proxy.com";
}

export interface UpdateDownloadResult {
  path: string;
  sha256: string;
  size: number;
  route: string;
  verified: boolean;
}

export interface UpdateProgressEvent {
  downloadId: string;
  route: string;
  downloaded: number;
  total: number;
  stage: "downloading" | "verifying" | "verified" | "fallback" | "cancelled" | "error";
  note: string;
}

export interface RelayQueueStats {
  count: number;
  maxCount: number;
  bytes: number;
  maxBytes: number;
}

export interface RelayBlobBypassInfo {
  enabled: boolean;
  maxBytes: number;
}

export interface AppSettings {
  /** 密文块原始字节大小 */
  blockSize: number;
  /** 闲置自动锁定分钟数（0 表示关闭） */
  autoLockMins: number;
  /** 切换后台 / 页面隐藏时立即锁定 */
  lockOnBlur: boolean;
  /** 多端同步时自动传输 ≤ 2 MiB 图片 */
  syncSmallImages?: boolean;
  /** 发送图片时默认本地智能压缩（WebP/JPEG，可随时切原图） */
  compressImages?: boolean;
  /** 大于 192 KiB 的文件在私人中继支持 R2/磁盘旁路时使用 PGB1 密文直传（需对端为支持版本；关闭则走兼容分片） */
  useRelayBlobBypass?: boolean;
  /** 窗口级前向保密：单设备下自动轮换抗量子封装预钥的周期天数（0=关闭，默认 7 天） */
  autoRotatePrekeyDays?: number;
  /** 封装预钥滚动后旧子私钥保留宽限期天数（1–30 天，默认 14 天；到期自动安全擦除） */
  prekeyGraceDays?: number;
  /** 启用向后兼容的 PigeonSeal v2 分档随机填充（512 B / 2 KiB / 8 KiB） */
  padSealedMessages?: boolean;
  /** 端到端加密已读回执（遵循双向互惠规则） */
  readReceipts: boolean;
  /** 零明文系统通知 */
  desktopNotifications: boolean;
  /** 应用内更新下载线路："gh-proxy.com"（默认，自动回退）| "ghproxy.net"（自动回退）| "github"（仅直连） */
  updateDownloadMode: UpdateDownloadMode;
  autoCheckUpdates: boolean;
  ignoredUpdateVersion: string;
}

export const DEFAULT_SETTINGS: AppSettings = {
  blockSize: 1200,
  autoLockMins: 0,
  lockOnBlur: false,
  syncSmallImages: true,
  compressImages: true,
  useRelayBlobBypass: true,
  autoRotatePrekeyDays: 7,
  prekeyGraceDays: 14,
  padSealedMessages: true,
  readReceipts: true,
  desktopNotifications: true,
  updateDownloadMode: "gh-proxy.com",
  autoCheckUpdates: false,
  ignoredUpdateVersion: "",
};

export interface RelayDeviceInfo {
  deviceId: string;
  deviceName: string;
  online: boolean;
  createdAt: number;
  lastSeenAt: number;
  isCurrent: boolean;
}

export interface WipeProtectionStatus {
  hasWipePassphrase: boolean;
  /** 连续输错自动抹除次数阈值（0 表示关闭，推荐 10） */
  failedWipeLimit: number;
  failedUnlockCount: number;
}

export interface FileTransferState {
  fileId: string;
  /** 本地隔离存储 ID（按发送者 + fileId 派生，防止跨发送者碰撞，P1-10） */
  storageId?: string;
  /** 所属会话标识（用于在消息气泡落库前的哈希/上传阶段仍能展示带取消入口的待发卡片） */
  contactId?: number | null;
  groupId?: string | null;
  name: string;
  mime: string;
  size: number;
  direction: Direction;
  completedChunks: number;
  totalChunks: number;
  stage?: "hashing" | "transferring" | "verifying" | "ready" | "error" | "cancelled";
  status: "sending" | "receiving" | "ready" | "error" | "cancelled";
  /** 仅入站 PGB1 大对象旁路传输设为 true，用于在失败卡片精确展示「重试下载」按钮 */
  canRetryDownload?: boolean;
  error?: string | null;
}

export interface IdentityGateStatus {
  exists: boolean;
  hasPassphrase: boolean;
  workspaceEpoch: string;
}

export interface IdentityGuardResult {
  identity: Identity;
  workspaceEpoch: string;
}

export interface FailedUnlockResult {
  count: number;
  reachedLimit: boolean;
  workspaceEpoch: string;
}

export interface SettingEntry {
  key: string;
  value: string;
}

export interface ReplacementMessageInput {
  direction: Direction;
  body: string;
  msgId: string;
  blocks: string[];
  signatureOk: boolean;
  status: Message["status"];
  senderFpr: string;
  createdAt: number;
}

export interface ReplacementContactInput {
  name: string;
  publicKey: string;
  fingerprint: string;
  verified: boolean;
  createdAt: number;
  messages: ReplacementMessageInput[];
}

export interface SettingsGuardResult {
  workspaceEpoch: string;
}

export interface AttachmentVerifiedMeta {
  format?: "pga2" | "pga1" | "plain";
  plainSize?: number;
  sha256?: string;
  totalChunks?: number;
}

export interface AttachmentInfo {
  exists: boolean;
  size: number;
  verified: boolean;
  legacy?: boolean;
  format?: "pga2" | "pga1" | "plain" | null;
  plainSize?: number | null;
  sha256?: string | null;
  totalChunks?: number | null;
}

export interface PersistedFileTransfer {
  storageId: string;
  fileId: string;
  senderFpr: string;
  direction: Direction;
  contactId: number | null;
  groupId: string | null;
  status: string;
  verified: boolean;
  payload: string;
  updatedAt: number;
}

export interface ProfileSummary {
  id: string;
  label: string;
  fingerprintPrefix: string | null;
  createdAt: number;
  lastUsedAt: number;
}

export interface ProfileRegistrySnapshot {
  activeProfileId: string;
  profiles: ProfileSummary[];
}

export interface ProfileSwitchResult {
  activeProfileId: string;
  profiles: ProfileSummary[];
  lockGen: number;
}

export interface ProfileDeleteResult {
  activeProfileId: string;
  profiles: ProfileSummary[];
  lockGen: number;
}

export type KeystoreBackendKind =
  | "ios_keychain"
  | "macos_keychain"
  | "android_keystore_strongbox"
  | "android_keystore_tee"
  | "windows_dpapi"
  | "linux_secret_service"
  | "file_fallback_0600"
  | "web_browser_none";

export interface SecurityPosture {
  ramEncryptedCustody: boolean;
  kdfDefault: string;
  coreDumpDisabled: boolean;
  dumpableDisabled: boolean;
  debuggerAttachBlocked: boolean;
  mlockSupported: boolean;
  backupExcluded: boolean;
  keystoreBackend: KeystoreBackendKind;
}

// ---------- Serverless 单房间端点（Cloudflare Workers / Vercel） ----------

export type RoomMode = "dm" | "group";
export type RoomTransport = "ws" | "http";
export type RoomMemberRole = "owner" | "admin" | "member";
export type RoomStatus = "disconnected" | "connecting" | "online" | "pending_approval" | "error";

export interface PendingJoinSummary {
  fingerprint: string;
  displayName: string;
  pqAnchor: string | null;
  note: string;
  requestedAt: number;
  expiresAt: number;
}

export interface RoomLimitsInfo {
  maxBlocks: number;
  maxBlockBytes: number;
  maxBodyBytes: number;
  syncMaxBytes: number;
}

export interface RoomHealthInfo {
  ok: true;
  kind: "pigeon-room";
  protocol: number;
  mode: RoomMode;
  roomName: string;
  requiresSecret: boolean;
  joinApproval?: boolean;
  transports: RoomTransport[];
  limits?: RoomLimitsInfo;
  roomScope?: string;
  storageReady?: boolean;
}

export interface RoomMemberInfo {
  fingerprint: string;
  publicKey: string;
  bundle: string | null;
  joinedAt: number;
  online: boolean;
  role?: RoomMemberRole;
}

export interface RoomEndpoint {
  id: string;
  url: string;
  secret: string;
  mode: RoomMode;
  name: string;
  transport: RoomTransport;
  /** DM 房间绑定到的本地联系人 ID（等待对方加入时为 null） */
  contactId: number | null;
  /** 群聊房间绑定到的本地群组 ID（格式：sr_<hash(url)>，重加同房间自动衔接历史） */
  groupId: string | null;
  /** 可选：邀请链接或手动固定的预期对端指纹（防中继改写 DM 对端） */
  expectedPeerFpr?: string | null;
  /** 最近一次已知的房间容量限制 */
  limits?: RoomLimitsInfo;
  /** 群聊管理员审批待审令牌（严格受限，仅用于查询/撤回自身入群申请） */
  pendingToken?: string | null;
  /** 申请人提交的验证附言 */
  pendingNote?: string | null;
  /** 群聊入群审批状态：pending（待审批）| rejected（已拒绝）| expired（已过期或已失效） */
  approvalStatus?: "pending" | "rejected" | "expired" | null;
  /** 管理员拒绝理由（如有） */
  approvalReason?: string | null;
  /** 单调递增修订号：每次编辑/重申请/撤回/审批变更递增，防止旧状态轮询覆盖新节点 */
  revision?: number;
  /** 本机是否曾作为已批准成员成功加入该房间（冷启动遇到 unknown_member 时拒绝静默重新申请） */
  wasApproved?: boolean;
  createdAt: number;
}

export interface RoomEndpointRuntime {
  endpointId: string;
  status: RoomStatus;
  transport: RoomTransport;
  mode: RoomMode;
  roomName: string;
  maxMembers: number;
  members: RoomMemberInfo[];
  onlineFprs: string[];
  myRole?: RoomMemberRole;
  pendingJoinCount?: number;
  pendingJoins?: PendingJoinSummary[];
  limits?: RoomLimitsInfo;
  roomScope?: string | null;
  lastError: string | null;
  lastSyncAt: number | null;
}

/** 头像背景色（按字符串哈希取色，保证同一名字稳定） */
export function avatarColor(seed: string): string {
  const palette = [
    "#3a76f0", "#7c5cd6", "#0e8a6a", "#c7702b",
    "#c7546f", "#2b7ac7", "#8a6d3b", "#5b8c2b",
  ];
  let h = 0;
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  return palette[h % palette.length];
}

export function fingerprintGroups(fpr: string | null | undefined): string {
  if (!fpr) return "—";
  return fpr.toUpperCase().replace(/(.{4})/g, "$1 ").trim();
}

export function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
}

export function formatDate(ms: number): string {
  const d = new Date(ms);
  const today = new Date();
  const isSameDay = d.toDateString() === today.toDateString();
  if (isSameDay) return "今天";
  const yesterday = new Date(today.getTime() - 86400000);
  if (d.toDateString() === yesterday.toDateString()) return "昨天";
  return d.toLocaleDateString("zh-CN", { year: "numeric", month: "long", day: "numeric" });
}

export function shortTime(ms: number): string {
  const d = new Date(ms);
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return formatTime(ms);
  return d.toLocaleDateString("zh-CN", { month: "numeric", day: "numeric" });
}
