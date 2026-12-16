// AUTO-SYNCED from pigeon-room/core/src/types.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// Serverless 单房间中继核心类型定义（平台无关：Cloudflare Workers / Vercel / Node 共用）

export type RoomMode = "dm" | "group";
export type RoomTransport = "ws" | "http";

export interface RoomConfig {
  mode: RoomMode;
  roomName: string;
  roomSecret: string | null;
  /** 可选逻辑房间标识（用于挑战作用域绑定与键空间隔离） */
  roomId: string | null;
  /** 归一化后的小写指纹集合；null 表示未启用白名单 */
  allowedFprs: Set<string> | null;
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
  broadcastRoomState?(room: RoomSnapshot, online: string[], excludeFpr?: string): void;
  listLiveOnlineFprs?(): string[];
  /** 立即断开指定指纹的所有实时连接（成员退出或移出白名单时调用） */
  disconnectMember?(fpr: string, reason?: string): void;
}

export type MemberUpsertStatus = "inserted" | "updated" | "room_full";

export interface MemberJoinResult {
  status: MemberUpsertStatus;
  member?: StoredMember;
}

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
  memberJoinAtomic(member: Omit<StoredMember, "gen">, maxMembers: number): Promise<MemberJoinResult>;
  /**
   * 仅更新既有成员（绝不复活已离房成员；支持 expectedGen CAS 防并发覆盖）
   */
  memberUpdateIfExists(
    fpr: string,
    patch: { publicKey?: string; bundle?: string | null; updatedAt: number },
    expectedGen?: number,
  ): Promise<MemberUpdateResult>;
  /** 移除成员（同时原子清理其会话、在线心跳与待收队列） */
  memberDelete(fpr: string): Promise<void>;

  /** 仅当成员仍存在且代次匹配时签发会话令牌哈希 -> 指纹 */
  sessionPutIfMember(tokenHash: string, fpr: string, expectedGen: number, now: number): Promise<boolean>;
  /** 按令牌哈希查找指纹 */
  sessionGetFpr(tokenHash: string): Promise<string | null>;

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

  /** 清理过期 nonce / 过期离线消息 / 过期心跳 */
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
