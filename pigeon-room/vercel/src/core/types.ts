// AUTO-SYNCED from pigeon-room/core/src/types.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// Serverless 单房间中继核心类型定义（平台无关：Cloudflare Workers / Vercel / Node 共用）

export type RoomMode = "dm" | "group";
export type RoomTransport = "ws" | "http";
export type MemberRole = "owner" | "admin" | "member";

export interface RoomConfig {
  mode: RoomMode;
  roomName: string;
  roomSecret: string | null;
  /** 可选逻辑房间标识（用于挑战作用域绑定与键空间隔离） */
  roomId: string | null;
  /** 归一化后的小写指纹集合；null 表示未启用白名单 */
  allowedFprs: Set<string> | null;
  /** 是否启用群聊管理员审批入群（仅 mode === "group" 时生效） */
  joinApproval: boolean;
  /** 归一化后的固定群主指纹集合；null 表示首个加入者自动成为群主 */
  adminFprs: Set<string> | null;
  /** 是否显式允许开放公开房间（既无 ROOM_SECRET 也无 ALLOWED_FPRS，默认 false 强制 fail-closed，P1-22） */
  allowPublicRoom: boolean;
  maxMembers: number;
  queueTtlSecs: number;
  queueMax: number;
  /** 单收件人离线队列总字节上限（默认 16 MiB，P0-12） */
  maxQueueBytesPerRecipient: number;
  maxBlocks: number;
  maxBlockBytes: number;
  maxBodyBytes: number;
  syncMaxBytes: number;
  nonceTtlSecs: number;
  presenceTtlSecs: number;
}

export interface RoomEnvVars {
  ROOM_MODE?: string;
  ROOM_NAME?: string;
  ROOM_SECRET?: string;
  ROOM_ID?: string;
  ALLOWED_FPRS?: string;
  JOIN_APPROVAL?: string;
  ADMIN_FPRS?: string;
  ALLOW_PUBLIC_ROOM?: string;
  MAX_MEMBERS?: string;
  QUEUE_TTL_SECS?: string;
  QUEUE_MAX?: string;
  MAX_QUEUE_BYTES_PER_RECIPIENT?: string;
  MAX_BLOCKS?: string;
  MAX_BLOCK_BYTES?: string;
  MAX_BODY_BYTES?: string;
  SYNC_MAX_BYTES?: string;
}

export interface StoredMember {
  fingerprint: string;
  publicKey: string;
  bundle: string | null;
  joinedAt: number;
  updatedAt: number;
  /** 单调递增的成员记录代次（用于并发更新与会话签发 CAS，防止退出后复活） */
  gen: number;
  /** 成员角色（旧记录及 DM 模式默认 "member"） */
  role: MemberRole;
}

export interface PendingJoinRecord {
  fingerprint: string;
  publicKey: string;
  bundle: string | null;
  displayName: string;
  note: string;
  requestedAt: number;
  expiresAt: number;
}

export interface PendingJoinSummary {
  fingerprint: string;
  display_name: string;
  pq_anchor: string | null;
  note: string;
  requested_at: number;
  expires_at: number;
}

export interface PendingDecisionRecord {
  fingerprint: string;
  status: "approved" | "rejected";
  reason: string;
  decidedAt: number;
  expiresAt: number;
}

export interface PendingJoinResponse {
  status: "pending_approval";
  pending_token: string;
  fingerprint: string;
  room_name: string;
  requested_at: number;
  expires_at: number;
  note: string;
}

export interface JoinStatusResult {
  status: "pending" | "approved" | "rejected" | "expired";
  fingerprint: string;
  room_name: string;
  requested_at?: number;
  expires_at?: number;
  decided_at?: number;
  reason?: string;
}

export interface JoinCancelResult {
  cancelled: true;
  fingerprint: string;
}

export interface AdminPendingListResult {
  pending: PendingJoinSummary[];
  total: number;
}

export interface AdminApproveResult {
  approved: true;
  fingerprint: string;
  pending_join_count: number;
  room_member_count: number;
}

export interface AdminRejectResult {
  rejected: true;
  fingerprint: string;
  pending_join_count: number;
}

export interface AdminKickResult {
  kicked: true;
  fingerprint: string;
}

export interface AdminRoleResult {
  updated: true;
  fingerprint: string;
  role: "admin" | "member";
}

export interface QueuedMessage {
  id: string;
  toFpr: string;
  fromFpr: string;
  msgId: string;
  blocks: string[];
  createdAt: number;
  expiresAt: number;
}

export interface RoomMemberSnapshot {
  fingerprint: string;
  public_key: string;
  bundle: string | null;
  joined_at: number;
  online: boolean;
  role?: MemberRole;
}

export interface RoomSnapshot {
  mode: RoomMode;
  name: string;
  max_members: number;
  members: RoomMemberSnapshot[];
}

export interface RoomLimits {
  max_blocks: number;
  max_block_bytes: number;
  max_body_bytes: number;
  sync_max_bytes: number;
}

export interface HealthPayload {
  ok: true;
  kind: "pigeon-room";
  protocol: 2;
  mode: RoomMode;
  room_name: string;
  requires_secret: boolean;
  /** 仅返回布尔值，绝不向未鉴权探测泄露 ADMIN_FPRS 或待审批人数 */
  join_approval?: boolean;
  transport: RoomTransport[];
  limits: RoomLimits;
  room_scope?: string;
  storage_ready?: boolean;
}

export interface WireMessage {
  /** 服务端持久化队列 ID（客户端本地落库后凭此幂等 ACK 删除） */
  queue_id?: string;
  from: string;
  msg_id: string;
  blocks: string[];
  created_at: number;
  /** P1-20: 历史遗留单条超大消息无法在 sync_max_bytes 内完整下发时，以紧凑墓碑下发供客户端报错并 ACK 清空队列 */
  oversized?: boolean;
  byte_size?: number;
}

export interface JoinRequest {
  fingerprint: string;
  public_key: string;
  bundle?: string | null;
  sig_b64: string;
  nonce: string;
  secret?: string | null;
  note?: string | null;
  display_name?: string | null;
  auth_v?: 1 | 2;
  room_scope?: string;
  /** P1-20: 成员分页起始游标（默认 0） */
  members_cursor?: number;
  /** P1-20: 省略成员列表以预留更多消息字节预算 */
  omit_members?: boolean;
}

export interface AuthRequest {
  fingerprint: string;
  sig_b64: string;
  nonce: string;
  bundle?: string | null;
  auth_v?: 1 | 2;
  room_scope?: string;
  /** P1-20: 成员分页起始游标（默认 0） */
  members_cursor?: number;
  /** P1-20: 省略成员列表以预留更多消息字节预算 */
  omit_members?: boolean;
}

export interface SendRequest {
  msg_id: string;
  blocks: string[];
}

export interface AckRequest {
  queue_ids: string[];
}

export interface AckResult {
  acked: number;
  remaining: number;
}

export interface JoinOrAuthResult {
  token: string;
  fingerprint: string;
  room: RoomSnapshot;
  online: string[];
  queued: number;
  messages?: WireMessage[];
  has_more?: boolean;
  /** 仅向群主/管理员下发轻量化整数计数，绝不内联待审批公钥/密钥束 */
  pending_join_count?: number;
  /** P1-20: 成员快照分页状态，保证单次响应严格不超出 sync_max_bytes */
  members_omitted?: boolean;
  /** NEW4-P0-01: 当单条存量消息紧贴硬上限时，在 omit_members 页可临时省略 online 数组保消息完整送达 */
  online_omitted?: boolean;
  members_has_more?: boolean;
  members_next_cursor?: number | null;
  members_total?: number;
}

export interface FailedRecipient {
  fpr: string;
  code: string;
}

export interface SendResult {
  msg_id: string;
  delivered: number;
  queued: number;
  recipients: string[];
  failed_recipients?: FailedRecipient[];
}

export interface SyncResult {
  room: RoomSnapshot;
  online: string[];
  messages: WireMessage[];
  has_more?: boolean;
  /** 仅向群主/管理员下发轻量化整数计数 */
  pending_join_count?: number;
  /** P1-19: 服务端当前持久化生效的调用方 bundle SHA-256 哈希回执 */
  bundle_hash?: string | null;
  /** P1-20: 当分页拉取请求省略成员列表以节省字节预算时置 true */
  members_omitted?: boolean;
  /** NEW4-P0-01: 当单条存量消息紧贴硬上限时，在 omit_members 页可临时省略 online 数组保消息完整送达 */
  online_omitted?: boolean;
  /** P1-20: 成员快照是否还有下一页及下一个游标 */
  members_has_more?: boolean;
  members_next_cursor?: number | null;
  members_total?: number;
}

export interface LeaveResult {
  left: true;
  room: RoomSnapshot;
  members_omitted?: boolean;
  members_total?: number;
}

/** 签名验证器接口（生产用 OpenPGP，测试也可注入） */
export interface SignatureVerifier {
  parsePublicKey(armored: string): Promise<{ fingerprint: string; normalizedKey: string }>;
  verifyDetached(armoredPublicKey: string, sigB64: string, data: Uint8Array): Promise<boolean>;
}

/** 实时投递回调（Cloudflare DO WebSocket 提供；Vercel HTTP 模式不传或返回 false） */
export interface LiveDeliveryAdapter {
  deliverMessage(recipientFpr: string, msg: WireMessage): boolean;
  broadcastRoomState?(room: RoomSnapshot, online: string[], excludeFpr?: string, pendingJoinCount?: number): void;
  notifyPendingJoinsUpdated?(pendingJoinCount: number): void;
  notifyJoinDecision?(targetFpr: string, status: "approved" | "rejected", reason?: string): void;
  listLiveOnlineFprs?(): string[];
  /** 立即断开指定指纹的所有实时连接（成员退出、被踢或移出白名单时调用） */
  disconnectMember?(fpr: string, reason?: string): void;
}

export type MemberUpsertStatus = "inserted" | "updated" | "room_full";

export interface MemberJoinResult {
  status: MemberUpsertStatus;
  member?: StoredMember;
}

export type MemberJoinOrPendingResult =
  | { status: "inserted" | "updated"; member: StoredMember }
  | { status: "pending"; pending: PendingJoinRecord }
  | { status: "room_full" }
  | { status: "pending_full" };

export interface MemberJoinOrPendingParams {
  member: Omit<StoredMember, "gen" | "role">;
  mode: RoomMode;
  maxMembers: number;
  joinApproval: boolean;
  isEnvOwner: boolean;
  hasEnvAdmins: boolean;
  pendingMeta: {
    displayName: string;
    note: string;
    requestedAt: number;
    expiresAt: number;
  };
  maxPending: number;
  pendingTokenHash: string;
  now: number;
}

export interface ModerationPolicy {
  mode: RoomMode;
  fixedOwners: string[] | null;
  allowedFprs?: string[] | null;
}

export type ApprovePendingResult =
  | { status: "approved"; member: StoredMember }
  | { status: "not_member" | "forbidden" | "not_found" | "conflict" | "room_full" };

export type RejectPendingResult =
  | { status: "rejected" }
  | { status: "not_member" | "forbidden" | "not_found" | "conflict" };

export type PendingCancelAtomicResult =
  | { status: "cancelled"; fingerprint: string }
  | { status: "already_approved"; fingerprint: string }
  | { status: "already_rejected"; fingerprint: string; reason?: string }
  | { status: "bad_token" | "not_found" };

export type MemberKickResult =
  | { status: "kicked" }
  | { status: "not_member" | "forbidden" | "cannot_kick_self" | "unknown_member" | "cannot_kick_env_owner" };

export type MemberRoleUpdateResult =
  | { status: "updated"; member: StoredMember }
  | {
      status:
        | "not_member"
        | "forbidden"
        | "bad_role"
        | "cannot_change_self_role"
        | "unknown_member"
        | "cannot_demote_env_owner"
        | "not_found";
    };

export interface MemberUpdateResult {
  status: "updated" | "not_found" | "conflict";
  member?: StoredMember;
}

export interface QueuePushResult {
  ok: boolean;
  id?: string;
  duplicate?: boolean;
}

export interface QueuePeekResult {
  messages: WireMessage[];
  hasMore: boolean;
}

/** 持久化存储抽象接口（SQLite DO / Upstash Redis / Memory 共用） */
export interface RoomStore {
  /** 存入一次性挑战 nonce */
  noncePut(nonce: string, expiresAt: number): Promise<void>;
  /** 原子消费 nonce：存在且未过期返回 true 并删除；否则返回 false */
  nonceConsume(nonce: string, now: number): Promise<boolean>;

  /** 获取单个成员 */
  memberGet(fpr: string): Promise<StoredMember | null>;
  /** 列出全部成员（按 joinedAt 升序） */
  memberList(): Promise<StoredMember[]>;
  /**
   * 原子加入或刷新成员（仅供 join 调用）：
   * - 若已存在，更新 publicKey/bundle/updatedAt 并递增 gen，返回 "updated"
   * - 若不存在且当前人数 >= maxMembers，拒绝并返回 "room_full"
   * - 否则以 gen=1 插入并返回 "inserted"
   */
  memberJoinAtomic(member: Omit<StoredMember, "gen" | "role"> & { role?: MemberRole }, maxMembers: number): Promise<MemberJoinResult>;
  /**
   * 原子执行「直接入群 / 首个加入者成为群主 / 进入待审批队列」判定，杜绝并发首人竞态。
   */
  memberJoinOrPendingAtomic(params: MemberJoinOrPendingParams): Promise<MemberJoinOrPendingResult>;
  /**
   * 仅更新既有成员（绝不复活已离房成员；保留原有角色；支持 expectedGen CAS 防并发覆盖）
   */
  memberUpdateIfExists(
    fpr: string,
    patch: { publicKey?: string; bundle?: string | null; updatedAt: number },
    expectedGen?: number,
  ): Promise<MemberUpdateResult>;
  /** 原子更新成员角色（不更改 gen，避免并发 auth/sync 产生伪冲突） */
  memberSetRole(fpr: string, role: MemberRole): Promise<MemberUpdateResult>;
  /** 在单一原子操作内校验操作者权限、目标约束并调整成员角色 */
  memberSetRoleAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    nextRole: "admin" | "member";
  }): Promise<MemberRoleUpdateResult>;
  /** 在单一原子操作内校验操作者权限、目标约束并移出成员（必要时单次继任群主） */
  memberKickAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    now: number;
  }): Promise<MemberKickResult>;
  /** 根据当前房间策略原子协调群主角色（不创建重复永久群主） */
  reconcileOwners(policy: ModerationPolicy): Promise<StoredMember[]>;
  /** 移除成员（同时原子清理其会话、在线心跳与待收队列；可选原子执行群主继任） */
  memberDelete(fpr: string, opts?: { promoteSuccessor?: boolean; fixedOwners?: string[] | null }): Promise<void>;

  /** 仅当成员仍存在且代次匹配时签发会话令牌哈希 -> 指纹 */
  sessionPutIfMember(tokenHash: string, fpr: string, expectedGen: number, now: number): Promise<boolean>;
  /** 按令牌哈希查找指纹（仅成员会话；绝不包含 pending_token） */
  sessionGetFpr(tokenHash: string): Promise<string | null>;

  /** 待审批队列与独立 pending_token 隔离存储 */
  pendingCount(now: number): Promise<number>;
  pendingList(now: number): Promise<PendingJoinRecord[]>;
  pendingGet(fpr: string, now: number): Promise<PendingJoinRecord | null>;
  pendingTokenGetFpr(tokenHash: string, now: number): Promise<string | null>;
  pendingDecisionGet(fpr: string, now: number): Promise<PendingDecisionRecord | null>;
  /** 原子审批通过：在同一次原子操作内重验调用方权限、申请版本与容量，写入 approved 决策 */
  pendingApproveAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    maxMembers: number;
    now: number;
    decisionExpiresAt: number;
  }): Promise<ApprovePendingResult>;
  /** 原子拒绝：在同一次原子操作内重验调用方权限与申请版本，写入 rejected 决策 */
  pendingRejectAtomic(params: {
    actorFpr: string;
    policy: ModerationPolicy;
    targetFpr: string;
    expectedRequestedAt?: number;
    reason: string;
    now: number;
    decisionExpiresAt: number;
  }): Promise<RejectPendingResult>;
  /** 申请人凭待审令牌原子撤回待审批申请；若已批准/已拒绝则保留终态并返回显式状态 */
  pendingCancelAtomic(params: { tokenHash: string; now: number }): Promise<PendingCancelAtomicResult>;

  /** 记录成员心跳在线时间 */
  presenceTouch(fpr: string, expiresAt: number): Promise<void>;
  /** 列出心跳未过期的在线指纹 */
  presenceList(now: number): Promise<string[]>;

  /** 查询用户未过期离线消息数量 */
  queueCount(toFpr: string, now: number): Promise<number>;
  /** 原子压入一条离线消息（含过期清理、同 (toFpr,fromFpr,msgId) 幂等去重、条数与总字节上限检查，P0-12） */
  queuePush(
    msg: Omit<QueuedMessage, "id">,
    maxQueue: number,
    now: number,
    maxQueueBytes?: number,
  ): Promise<QueuePushResult>;
  /** 按字节预算分页读取未过期待确认消息（不删除！需等客户端落库后显式 queueAck） */
  queuePeek(
    toFpr: string,
    maxBytes: number,
    now: number,
    opts?: { tombstoneOversized?: boolean },
  ): Promise<QueuePeekResult>;
  /** 幂等确认并删除已落库的待收消息 ID 列表 */
  queueAck(toFpr: string, queueIds: string[]): Promise<number>;

  /** 清理过期 nonce / 过期离线消息 / 过期心跳 / 过期审批记录与令牌 */
  purgeExpired(now: number): Promise<void>;
}

export class RoomError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "RoomError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}
