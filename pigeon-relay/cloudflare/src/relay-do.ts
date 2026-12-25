// Cloudflare Durable Object：多房间私人中继（与经典 pigeon-relay 线路协议 100% 兼容）
// 支持 WebSocket Hibernation、SQLite 先持久化再推送、有界在途窗口 + 显式 ACK、
// 常量时间 RELAY_SECRET 校验、ALLOWED_FPRS 白名单与动态断开、公钥生命周期复检。
import { DurableObject } from "cloudflare:workers";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  MAX_DEVICES_PER_ACCOUNT,
  RelayError,
  isValidDeviceId,
  isValidFpr,
  normalizeFpr,
  parseRelayConfig,
  sanitizeDeviceName,
  type RelayConfig,
  type RelayEnvVars,
} from "./config.js";
import {
  authPayload,
  constantTimeSecretEqual,
  inspectDirectoryKeyMeta,
  parseAndValidatePublicKeyActive,
  randomHex,
  sha256Hex,
  validateBundle,
  verifyDetachedSignature,
  type DirectoryKeyMeta,
  type ValidatedBundleInfo,
} from "./auth.js";
import {
  RelaySqliteStore,
  migrateRelaySchema,
  type DeliveredReceipt,
  type GroupSnapshot,
} from "./sqlite-store.js";
import {
  PUSH_COOLDOWN_MS,
  dispatchZeroPlaintextWakeupDetailed,
  normalizePushKind,
  validatePushWebhookUrl,
  type PushKind,
} from "./push.js";

export interface RelayR2ObjectLike {
  body: ReadableStream<Uint8Array> | null;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface RelayR2UploadedPartLike {
  partNumber: number;
  etag: string;
}

export interface RelayR2MultipartUploadLike {
  uploadPart(
    partNumber: number,
    value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array>,
  ): Promise<RelayR2UploadedPartLike>;
  complete(uploadedParts: RelayR2UploadedPartLike[]): Promise<unknown>;
  abort(): Promise<void>;
}

export interface RelayR2BucketLike {
  put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string): Promise<unknown>;
  get(key: string): Promise<RelayR2ObjectLike | null>;
  delete(key: string | string[]): Promise<void>;
  createMultipartUpload?(key: string): Promise<RelayR2MultipartUploadLike>;
}

export interface CloudflareRelayEnv extends RelayEnvVars {
  RELAY: DurableObjectNamespace<PigeonRelayDO>;
  /** 可选 Cloudflare R2 绑定：启用后支持端到端加密大对象旁路（未绑定自动回退 192 KiB 队列分片） */
  BLOBS?: RelayR2BucketLike;
}

interface WsAttachment {
  nonce: string;
  fpr: string | null;
  deviceId: string;
  inFlight: number[];
  lastFlushedId: number;
}

interface RateBucket {
  sec: number;
  frames: number;
  acks: number;
}

const QUEUE_PAGE_SIZE = 64;
const RATE_LIMIT_PER_SEC = 30;
const ACK_RATE_LIMIT_PER_SEC = 300;
const MAX_GROUP_NAME_CHARS = 64;
const MAX_MSG_ID_LEN = 128;
const MAX_PRESENCE_FPRS = 256;
const MAX_BLOBS_PER_UPLOADER = 100;
const MAX_BLOB_BYTES_PER_UPLOADER = 512 * 1024 * 1024;
const MAX_CONCURRENT_BLOB_UPLOADS = 2;
const R2_MULTIPART_PART_BYTES = 5 * 1024 * 1024;
const MAX_NON_MULTIPART_BUFFERED_BYTES = 16 * 1024 * 1024;
const BLOB_HTTP_RATE_WINDOW_MS = 60_000;
const BLOB_HTTP_RATE_LIMIT = 30;
const BLOB_RESERVATION_TTL_MS = 120_000;
const BLOB_PURGE_BATCH_SIZE = 100;
const BLOB_ID_RE = /^[0-9a-f]{32}$/;
const encoder = new TextEncoder();

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Expose-Headers": "X-Pigeon-Blob-Sha256, Retry-After",
};

function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...(extraHeaders ?? {}),
    },
  });
}

function sendJson(ws: WebSocket, frame: Record<string, unknown>): boolean {
  try {
    ws.send(JSON.stringify(frame));
    return true;
  } catch {
    return false;
  }
}

export class PigeonRelayDO extends DurableObject<CloudflareRelayEnv> {
  private readonly store: RelaySqliteStore;
  private readonly config: RelayConfig | null = null;
  private readonly configError: RelayError | null = null;
  private readonly rateBuckets = new WeakMap<WebSocket, RateBucket>();
  private readonly blobRateBuckets = new Map<string, { windowStart: number; count: number }>();
  private readonly activeBlobUploadIds = new Set<string>();
  private inFlightBlobUploads = 0;
  private readonly displayNameCache = new Map<string, { publicKey: string; meta: DirectoryKeyMeta }>();

  constructor(ctx: DurableObjectState, env: CloudflareRelayEnv) {
    super(ctx, env);
    const txSync =
      typeof ctx.storage.transactionSync === "function"
        ? <T>(fn: () => T): T => ctx.storage.transactionSync(fn)
        : undefined;
    this.store = new RelaySqliteStore(ctx.storage.sql, txSync);
    try {
      this.config = parseRelayConfig(env);
    } catch (err) {
      this.configError =
        err instanceof RelayError
          ? err
          : new RelayError("bad_config", "中继配置无效", 500);
    }
    ctx.blockConcurrencyWhile(async () => {
      migrateRelaySchema(this.ctx.storage.sql);
      if (this.config?.allowedFprs) {
        this.enforceAllowedFprsOnAllSockets(this.config.allowedFprs);
      }
    });
  }

  private requireConfig(): RelayConfig {
    if (this.configError || !this.config) {
      throw this.configError ?? new RelayError("bad_config", "中继配置无效", 500);
    }
    return this.config;
  }

  private getAttachment(ws: WebSocket): WsAttachment {
    const raw = ws.deserializeAttachment() as Partial<WsAttachment> | null;
    return {
      nonce: typeof raw?.nonce === "string" ? raw.nonce : "",
      fpr: typeof raw?.fpr === "string" && raw.fpr ? raw.fpr : null,
      deviceId: typeof raw?.deviceId === "string" ? raw.deviceId : "",
      inFlight: Array.isArray(raw?.inFlight)
        ? raw.inFlight.filter((id): id is number => typeof id === "number" && Number.isSafeInteger(id) && id > 0)
        : [],
      lastFlushedId:
        typeof raw?.lastFlushedId === "number" && Number.isSafeInteger(raw.lastFlushedId) && raw.lastFlushedId >= 0
          ? raw.lastFlushedId
          : 0,
    };
  }

  private setAttachment(ws: WebSocket, att: WsAttachment): void {
    ws.serializeAttachment(att);
  }

  private isFprAllowed(config: RelayConfig, fpr: string): boolean {
    return config.allowedFprs === null || config.allowedFprs.has(fpr);
  }

  private disconnectSocketAsNotAllowed(ws: WebSocket): void {
    this.setAttachment(ws, { nonce: "", fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });
    sendJson(ws, { type: "error", code: "not_allowed", message: "你的指纹不在该中继白名单内" });
    try {
      ws.close(4001, "not_allowed");
    } catch {
      // 忽略关闭失败
    }
  }

  private disconnectDeviceSockets(fpr: string, deviceId: string): void {
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (att.fpr !== fpr || att.deviceId !== deviceId) continue;
      this.setAttachment(sock, { nonce: "", fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });
      sendJson(sock, { type: "error", code: "device_revoked", message: "该设备已被其他设备移除" });
      try {
        sock.close(4002, "device_revoked");
      } catch {
        // 忽略关闭失败
      }
    }
  }

  private broadcastDevicesChanged(config: RelayConfig, fpr: string, deviceCount: number, excludeWs?: WebSocket): void {
    for (const sock of this.ctx.getWebSockets()) {
      if (excludeWs && sock === excludeWs) continue;
      const att = this.getAttachment(sock);
      if (att.fpr !== fpr) continue;
      if (!this.isFprAllowed(config, att.fpr)) {
        this.disconnectSocketAsNotAllowed(sock);
        continue;
      }
      sendJson(sock, { type: "devices_changed", device_count: deviceCount });
    }
  }

  private parseOptionalDeviceMeta(
    frame: Record<string, unknown>,
    op: string,
  ): { deviceId: string; deviceName: string } {
    let deviceId = "";
    // P2-02: 严格区分省略属性与显式 null/空字符串/非法值
    if (Object.prototype.hasOwnProperty.call(frame, "device_id") && frame.device_id !== undefined) {
      if (typeof frame.device_id !== "string" || !isValidDeviceId(frame.device_id)) {
        throw new RelayError("bad_frame", "device_id 须为 8–64 位字母、数字、下划线或连字符", 400, { op });
      }
      deviceId = frame.device_id;
    }
    let deviceName = "";
    if (Object.prototype.hasOwnProperty.call(frame, "device_name") && frame.device_name !== undefined) {
      if (typeof frame.device_name !== "string") {
        throw new RelayError("bad_frame", "device_name 格式无效", 400, { op });
      }
      deviceName = sanitizeDeviceName(frame.device_name);
    }
    return { deviceId, deviceName };
  }

  private enforceAllowedFprsOnAllSockets(allowedFprs: Set<string>): void {
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr && !allowedFprs.has(att.fpr)) {
        this.disconnectSocketAsNotAllowed(ws);
      }
    }
  }

  private issueNonce(config: RelayConfig, now = Date.now()): string {
    const nonce = randomHex(16);
    this.store.noncePut(nonce, now + config.nonceTtlSecs * 1000);
    return nonce;
  }

  private async ensureCleanupAlarm(): Promise<void> {
    const existing = await this.ctx.storage.getAlarm();
    if (!existing) {
      await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    }
  }

  private consumeRateBudget(ws: WebSocket, isAck: boolean, now: number): boolean {
    const sec = Math.floor(now / 1000);
    let bucket = this.rateBuckets.get(ws);
    if (!bucket || bucket.sec !== sec) {
      bucket = { sec, frames: 0, acks: 0 };
      this.rateBuckets.set(ws, bucket);
    }
    if (isAck) {
      bucket.acks += 1;
      return bucket.acks <= ACK_RATE_LIMIT_PER_SEC;
    }
    bucket.frames += 1;
    return bucket.frames <= RATE_LIMIT_PER_SEC;
  }

  private pushGroupStates(ws: WebSocket, fpr: string): void {
    const groups = this.store.groupsForMember(fpr);
    for (const g of groups) {
      this.sendGroupState(ws, g);
    }
  }

  private sendGroupState(ws: WebSocket, g: GroupSnapshot): void {
    sendJson(ws, {
      type: "group_state",
      group_id: g.groupId,
      name: g.name,
      creator: g.creator,
      members: g.members,
    });
  }

  private broadcastGroupState(config: RelayConfig, members: string[], g: GroupSnapshot): void {
    const memberSet = new Set(members);
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (!att.fpr || !memberSet.has(att.fpr)) continue;
      if (!this.isFprAllowed(config, att.fpr)) {
        this.disconnectSocketAsNotAllowed(ws);
        continue;
      }
      this.sendGroupState(ws, g);
    }
  }

  private reconcileInFlight(ws: WebSocket, att: WsAttachment, fpr: string, deviceId: string, now: number): WsAttachment {
    if (att.inFlight.length === 0) return att;
    const liveIds = this.store.queueExistingIds(fpr, att.inFlight, now, deviceId);
    const filtered = att.inFlight.filter((id) => liveIds.has(id));
    if (filtered.length !== att.inFlight.length) {
      att.inFlight = filtered;
      this.setAttachment(ws, att);
    }
    return att;
  }

  private flushQueue(ws: WebSocket, fpr: string, deviceId: string, now: number): void {
    const att = this.reconcileInFlight(ws, this.getAttachment(ws), fpr, deviceId, now);
    if (att.fpr !== fpr || att.deviceId !== deviceId) return;
    const freeSlots = Math.max(0, QUEUE_PAGE_SIZE - att.inFlight.length);
    if (freeSlots === 0) return;

    const inFlightSet = new Set(att.inFlight);
    const rows = this.store.queuePeekAfter(fpr, att.lastFlushedId, freeSlots, now, deviceId);
    let updated = false;

    for (const row of rows) {
      if (inFlightSet.has(row.id)) continue;
      const frame =
        row.kind === "sync"
          ? {
              type: "sync_message",
              from_device_id: row.fromDeviceId,
              msg_id: row.msgId,
              blocks: row.blocks,
              queue_id: row.id,
            }
          : {
              type: "message",
              from: row.fromFpr,
              group_id: row.groupId,
              msg_id: row.msgId,
              blocks: row.blocks,
              queue_id: row.id,
              ...(row.createdAt > 0 ? { created_at: row.createdAt } : {}),
            };
      const sent = sendJson(ws, frame);
      if (!sent) break;
      att.inFlight.push(row.id);
      inFlightSet.add(row.id);
      if (row.id > att.lastFlushedId) att.lastFlushedId = row.id;
      updated = true;
    }

    if (updated) {
      this.setAttachment(ws, att);
    }
  }

  private deliverLiveMessage(
    config: RelayConfig,
    recipientFpr: string,
    targetDeviceId: string,
    msg: {
      queueId: number;
      from: string;
      fromDeviceId?: string;
      groupId: string | null;
      msgId: string;
      blocks: string[];
      kind?: "msg" | "sync";
      createdAt?: number;
    },
    now: number,
  ): boolean {
    let delivered = false;
    const kind = msg.kind ?? "msg";
    for (const ws of this.ctx.getWebSockets()) {
      const att = this.getAttachment(ws);
      if (att.fpr !== recipientFpr || att.deviceId !== targetDeviceId) continue;
      if (!this.isFprAllowed(config, att.fpr)) {
        this.disconnectSocketAsNotAllowed(ws);
        continue;
      }
      this.reconcileInFlight(ws, att, recipientFpr, targetDeviceId, now);
      // 保留在途窗口上限，避免单连接堆积无限未确认帧；满窗时留在队列等待 ACK 后补发
      if (att.inFlight.length >= QUEUE_PAGE_SIZE || att.inFlight.includes(msg.queueId)) {
        continue;
      }
      // 严禁实时消息越过尚未冲刷的积压行（防止 lastFlushedId 跳过旧队列导致漏发）
      if (this.store.queueHasBetween(recipientFpr, att.lastFlushedId, msg.queueId, now, targetDeviceId)) {
        this.flushQueue(ws, recipientFpr, targetDeviceId, now);
        continue;
      }
      const frame =
        kind === "sync"
          ? {
              type: "sync_message",
              from_device_id: msg.fromDeviceId ?? "",
              msg_id: msg.msgId,
              blocks: msg.blocks,
              queue_id: msg.queueId,
            }
          : {
              type: "message",
              from: msg.from,
              group_id: msg.groupId,
              msg_id: msg.msgId,
              blocks: msg.blocks,
              queue_id: msg.queueId,
              ...(typeof msg.createdAt === "number" && msg.createdAt > 0 ? { created_at: msg.createdAt } : {}),
            };
      const sent = sendJson(ws, frame);
      if (!sent) continue;
      att.inFlight.push(msg.queueId);
      if (msg.queueId > att.lastFlushedId) att.lastFlushedId = msg.queueId;
      this.setAttachment(ws, att);
      delivered = true;
    }
    return delivered;
  }

  private async precomputeSessionToken(): Promise<{ token: string; tokenHash: string }> {
    const token = randomHex(32);
    const tokenHash = await sha256Hex(token);
    return { token, tokenHash };
  }

  private replyAuthErrorWithFreshNonce(ws: WebSocket, config: RelayConfig, code: string, message: string, now: number): void {
    const freshNonce = this.issueNonce(config, now);
    this.setAttachment(ws, { nonce: freshNonce, fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });
    sendJson(ws, { type: "error", code, message, nonce: freshNonce });
  }

  private requireAuthedAllowed(ws: WebSocket, config: RelayConfig): string {
    const att = this.getAttachment(ws);
    if (!att.fpr) {
      throw new RelayError("not_authed", "请先认证");
    }
    if (!this.isFprAllowed(config, att.fpr)) {
      this.disconnectSocketAsNotAllowed(ws);
      throw new RelayError("not_allowed", "你的指纹不在该中继白名单内");
    }
    return att.fpr;
  }

  private async purgeExpiredBlobs(now: number): Promise<boolean> {
    if (!this.env.BLOBS) {
      // I-5: 部署时若移除可选 R2 绑定，严禁删除 SQLite 索引行，避免残留 R2 对象永久失联；
      // 保留索引由 alarm() 按小时级退避重试（hasExpiringRecords() 仍为 true），恢复绑定后自动清理。
      return false;
    }
    const rawExpired = this.store.blobListExpired(now, BLOB_PURGE_BATCH_SIZE + this.activeBlobUploadIds.size);
    const expiredIds = rawExpired
      .filter((id) => !this.activeBlobUploadIds.has(id))
      .slice(0, BLOB_PURGE_BATCH_SIZE);
    if (expiredIds.length === 0) return false;
    try {
      // 单次批量删除（仅消耗 1 次子请求），绝不触发 Workers 免费计划 50 次子请求上限；
      // 且仅在 R2 批量删除成功后再删 SQLite 记录，防止删除失败造成 R2 永久孤儿对象。
      await this.env.BLOBS.delete(expiredIds.map((id) => `blobs/${id}`));
    } catch {
      return true;
    }
    for (const id of expiredIds) {
      this.store.blobDelete(id);
    }
    return expiredIds.length >= BLOB_PURGE_BATCH_SIZE;
  }

  private enforceBlobRateLimit(fpr: string, now: number): void {
    const cur = this.blobRateBuckets.get(fpr);
    if (!cur || now - cur.windowStart >= BLOB_HTTP_RATE_WINDOW_MS) {
      if (cur) {
        this.blobRateBuckets.delete(fpr);
      } else if (this.blobRateBuckets.size >= 2048) {
        for (const [k, v] of this.blobRateBuckets) {
          if (now - v.windowStart >= BLOB_HTTP_RATE_WINDOW_MS) {
            this.blobRateBuckets.delete(k);
          }
        }
        // 硬上限防 DoS：60s 窗口内若仍超 2048 活跃账号，按 Map 插入顺序 O(1) 淘汰最旧条目
        while (this.blobRateBuckets.size >= 2048) {
          const oldestKey = this.blobRateBuckets.keys().next().value;
          if (oldestKey === undefined) break;
          this.blobRateBuckets.delete(oldestKey);
        }
      }
      this.blobRateBuckets.set(fpr, { windowStart: now, count: 1 });
      return;
    }
    if (cur.count >= BLOB_HTTP_RATE_LIMIT) {
      const retryAfterSecs = Math.max(1, Math.ceil((BLOB_HTTP_RATE_WINDOW_MS - (now - cur.windowStart)) / 1000));
      throw new RelayError("rate_limited", "加密大对象请求过于频繁，请稍后再试", 429, { retryAfterSecs });
    }
    cur.count += 1;
  }

  private async authenticateHttpBearer(
    request: Request,
    config: RelayConfig,
    now: number,
  ): Promise<{ fingerprint: string; deviceId: string }> {
    const authHeader = request.headers.get("Authorization") ?? "";
    const m = /^Bearer\s+([^\s]+)$/i.exec(authHeader.trim());
    if (!m || m[1].length > 256) {
      throw new RelayError("not_authed", "缺少有效的 Bearer 会话令牌", 401);
    }
    const tokenHash = await sha256Hex(m[1]);
    const sess = this.store.sessionGet(tokenHash);
    if (!sess) {
      throw new RelayError("bad_token", "会话令牌无效或已失效", 401);
    }
    if (sess.deviceId && !this.store.deviceGet(sess.fingerprint, sess.deviceId)) {
      this.store.sessionDelete(tokenHash);
      throw new RelayError("bad_token", "关联设备已被移除，请重新认证", 401);
    }
    if (config.allowedFprs && !config.allowedFprs.has(sess.fingerprint)) {
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(sess.fingerprint);
      throw new RelayError("not_allowed", "你的指纹不在该中继白名单内", 403);
    }
    // CF-3: 先按账号限流再执行 CPU 密集型 OpenPGP 公钥活性校验，杜绝超限洪水打满 CPU
    this.enforceBlobRateLimit(sess.fingerprint, now);
    // F-02 对齐：HTTP Bearer 同样复检存储 OpenPGP 公钥活性，吊销或过期立即作废全部会话
    const storedKey = this.store.accountGet(sess.fingerprint);
    if (!storedKey) {
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(sess.fingerprint);
      throw new RelayError("bad_token", "会话关联账号不存在，请重新认证", 401);
    }
    try {
      const active = await parseAndValidatePublicKeyActive(storedKey, new Date(now));
      if (active.fingerprint !== sess.fingerprint) {
        this.store.sessionDelete(tokenHash);
        this.store.sessionDeleteForFpr(sess.fingerprint);
        throw new RelayError("bad_token", "存储公钥与会话指纹不匹配，请重新认证", 401);
      }
    } catch (err) {
      if (err instanceof RelayError) throw err;
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(sess.fingerprint);
      throw new RelayError(
        "bad_token",
        err instanceof Error ? err.message : "存储公钥已吊销或过期，请重新认证",
        401,
      );
    }
    return sess;
  }

  private concatChunks(chunks: Uint8Array[], total: number): Uint8Array {
    if (chunks.length === 1 && chunks[0].byteLength === total) {
      return chunks[0];
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return out;
  }

  /**
   * 恒定低内存流式上传至 R2 并增量计算 SHA-256：
   * - <= 5 MiB 走单次 BLOBS.put（仅 1 次子请求）；
   * - > 5 MiB 在支持 createMultipartUpload 的真实 R2 上按 5 MiB 分段直传，峰值堆内存 ~5–10 MiB，避免撞穿 DO 128 MB 内存上限。
   */
  private async streamUploadToR2(
    key: string,
    request: Request,
    maxBytes: number,
    onHeartbeat?: () => void,
  ): Promise<{ size: number; sha256: string }> {
    const bucket = this.env.BLOBS;
    if (!bucket) {
      throw new RelayError("blob_disabled", "当前中继未绑定 R2 密文大对象存储", 501);
    }
    if (!request.body) {
      throw new RelayError("bad_request", "请求体为空", 400);
    }
    const hasMultipart = typeof bucket.createMultipartUpload === "function";
    const effectiveMax = hasMultipart ? maxBytes : Math.min(maxBytes, MAX_NON_MULTIPART_BUFFERED_BYTES);
    const reader = request.body.getReader();
    const hasher = nobleSha256.create();
    let total = 0;
    let bufChunks: Uint8Array[] = [];
    let bufLen = 0;
    const mpState: { current: RelayR2MultipartUploadLike | null } = { current: null };
    const uploadedParts: RelayR2UploadedPartLike[] = [];
    let partNo = 1;

    const flushPart = async (exactLen: number) => {
      if (!mpState.current) {
        mpState.current = await bucket.createMultipartUpload!(key);
      }
      const partBuf = new Uint8Array(exactLen);
      let filled = 0;
      while (filled < exactLen && bufChunks.length > 0) {
        const head = bufChunks[0];
        const need = exactLen - filled;
        if (head.byteLength <= need) {
          partBuf.set(head, filled);
          filled += head.byteLength;
          bufChunks.shift();
        } else {
          partBuf.set(head.subarray(0, need), filled);
          bufChunks[0] = head.subarray(need);
          filled += need;
        }
      }
      bufLen -= exactLen;
      const uploaded = await mpState.current.uploadPart(partNo++, partBuf);
      uploadedParts.push(uploaded);
      onHeartbeat?.();
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > effectiveMax) {
          await reader.cancel().catch(() => {});
          throw new RelayError("blob_too_large", `加密大对象超过上限（${effectiveMax} B）`, 413);
        }
        hasher.update(value);
        bufChunks.push(value);
        bufLen += value.byteLength;
        if (hasMultipart) {
          // 仅严格超过 5 MiB 才开启 multipart；精确 5 MiB 走单次 BLOBS.put（仅 1 次子请求）
          while (bufLen > R2_MULTIPART_PART_BYTES) {
            await flushPart(R2_MULTIPART_PART_BYTES);
          }
        }
      }
      if (total === 0) {
        throw new RelayError("bad_request", "请求体不能为空", 400);
      }
      if (mpState.current) {
        if (bufLen > 0) {
          await flushPart(bufLen);
        }
        await mpState.current.complete(uploadedParts);
      } else {
        const single = this.concatChunks(bufChunks, bufLen);
        bufChunks = [];
        bufLen = 0;
        await bucket.put(key, single);
      }
      return { size: total, sha256: bytesToHex(hasher.digest()) };
    } catch (err) {
      if (mpState.current) {
        await mpState.current.abort().catch(() => {});
      }
      throw err;
    } finally {
      reader.releaseLock();
    }
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    this.store.purgeExpired(now);
    const moreBlobs = await this.purgeExpiredBlobs(now);
    if (moreBlobs) {
      await this.ctx.storage.setAlarm(Date.now() + 60_000);
    } else if (this.store.hasExpiringRecords()) {
      await this.ctx.storage.setAlarm(Date.now() + 3600_000);
    }
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      const config = this.requireConfig();
      if (config.allowedFprs) {
        this.enforceAllowedFprsOnAllSockets(config.allowedFprs);
      }
      const blobBypassEnabled = Boolean(this.env.BLOBS);

      if (path === "/" || path === "/health") {
        // 严格零泄露：仅返回公开能力声明，绝不暴露账号、群组或指纹信息
        return jsonResponse({
          ok: true,
          kind: "pigeon-relay",
          runtime: "cloudflare-workers",
          protocol: 1,
          server_name: config.serverName,
          requires_secret: config.relaySecret !== null,
          directory_enabled: config.allowDirectory,
          device_sync_enabled: true,
          push_wakeup_enabled: true,
          blob_bypass_enabled: blobBypassEnabled,
          blob_max_bytes: blobBypassEnabled ? Math.min(config.blobMaxBytes, config.blobMaxTotalBytes) : 0,
          limits: {
            max_blocks: config.maxBlocks,
            max_block_bytes: config.maxBlockBytes,
            max_group_members: config.maxGroupMembers,
            queue_max: config.queueMax,
            max_queue_bytes_per_recipient: config.maxQueueBytesPerRecipient,
          },
        });
      }

      if (path === "/blobs" && request.method === "POST") {
        if (!this.env.BLOBS) {
          return jsonResponse({ error: { code: "blob_disabled", message: "当前中继未绑定 R2 密文大对象存储" } }, 501);
        }
        const now = Date.now();
        const sess = await this.authenticateHttpBearer(request, config, now);
        const effectiveSingleCap = Math.min(config.blobMaxBytes, config.blobMaxTotalBytes);
        const clHeader = request.headers.get("Content-Length");
        let parsedCl: number | null = null;
        if (clHeader !== null && clHeader.trim() !== "") {
          const clTrimmed = clHeader.trim();
          if (!/^\d+$/.test(clTrimmed)) {
            return jsonResponse({ error: { code: "bad_request", message: "Content-Length 格式无效" } }, 400);
          }
          const n = Number(clTrimmed);
          if (!Number.isSafeInteger(n) || n < 0) {
            return jsonResponse({ error: { code: "bad_request", message: "Content-Length 格式无效" } }, 400);
          }
          if (n === 0) {
            return jsonResponse({ error: { code: "bad_request", message: "请求体不能为空" } }, 400);
          }
          if (n > effectiveSingleCap) {
            return jsonResponse({ error: { code: "blob_too_large", message: `加密大对象超过上限（${effectiveSingleCap} B）` } }, 413);
          }
          parsedCl = n;
        }
        // CF-2 & I-7: 在任何 await（如 purgeExpiredBlobs）之前同步占位并发槽，消除 TOCTOU 绕过上限，并发满 429 同样返回正整数 Retry-After
        if (this.inFlightBlobUploads >= MAX_CONCURRENT_BLOB_UPLOADS) {
          return jsonResponse(
            { error: { code: "rate_limited", message: "当前中继并发大对象上传数已满，请稍后再试" } },
            429,
            { "Retry-After": "5" },
          );
        }
        this.inFlightBlobUploads += 1;
        let reservedBlobId: string | null = null;
        let uploadedToR2 = false;
        try {
          await this.purgeExpiredBlobs(Date.now());
          const reserveNow = Date.now();
          const blobId = randomHex(16);
          const reservation = this.store.blobReserveQuota({
            blobId,
            uploaderFpr: sess.fingerprint,
            requestedSize: parsedCl,
            maxSingleBytes: effectiveSingleCap,
            maxBlobsPerUploader: MAX_BLOBS_PER_UPLOADER,
            maxBytesPerUploader: MAX_BLOB_BYTES_PER_UPLOADER,
            maxTotalBytes: config.blobMaxTotalBytes,
            now: reserveNow,
            reservationTtlMs: BLOB_RESERVATION_TTL_MS,
          });
          if (!reservation) {
            return jsonResponse(
              { error: { code: "blob_quota_exceeded", message: "中继加密大对象暂存配额已满，请稍后再试" } },
              413,
            );
          }
          reservedBlobId = blobId;
          this.activeBlobUploadIds.add(blobId);
          const key = `blobs/${blobId}`;
          const { size, sha256 } = await this.streamUploadToR2(key, request, reservation.allowedMaxBytes, () => {
            this.store.blobTouchReservation(blobId, Date.now() + BLOB_RESERVATION_TTL_MS);
          });
          uploadedToR2 = true;
          const finishedNow = Date.now();
          const expiresAt = finishedNow + config.blobTtlSecs * 1000;
          const finalized = this.store.blobFinalize(blobId, size, sha256, expiresAt);
          if (!finalized) {
            throw new RelayError("internal", "大对象预占元数据已丢失，请重试上传", 500);
          }
          await this.ensureCleanupAlarm();
          return jsonResponse(
            {
              blob_id: blobId,
              size,
              sha256,
              expires_at: expiresAt,
            },
            201,
          );
        } catch (uploadErr) {
          if (reservedBlobId) {
            const key = `blobs/${reservedBlobId}`;
            if (uploadedToR2) {
              // CF-2: 先删 R2 对象，仅在 R2 删除成功后再删 SQLite 记录；若 R2 删失败则标为立即可清理交由 alarm 兜底
              let r2Deleted = true;
              try {
                await this.env.BLOBS.delete(key);
              } catch {
                r2Deleted = false;
              }
              if (r2Deleted) {
                this.store.blobDelete(reservedBlobId);
              } else {
                this.store.blobExpireNow(reservedBlobId);
                await this.ctx.storage.setAlarm(Date.now() + 60_000).catch(() => {});
              }
            } else {
              this.store.blobDelete(reservedBlobId);
            }
          }
          throw uploadErr;
        } finally {
          if (reservedBlobId) {
            this.activeBlobUploadIds.delete(reservedBlobId);
          }
          this.inFlightBlobUploads = Math.max(0, this.inFlightBlobUploads - 1);
        }
      }

      if (path.startsWith("/blobs/") && request.method === "GET") {
        if (!this.env.BLOBS) {
          return jsonResponse({ error: { code: "blob_disabled", message: "当前中继未绑定 R2 密文大对象存储" } }, 501);
        }
        const now = Date.now();
        await this.authenticateHttpBearer(request, config, now);
        const blobId = path.slice("/blobs/".length);
        if (!BLOB_ID_RE.test(blobId)) {
          return jsonResponse({ error: { code: "bad_blob_id", message: "无效的大对象 ID" } }, 400);
        }
        const meta = this.store.blobGet(blobId);
        if (!meta || !meta.sha256) {
          return jsonResponse({ error: { code: "not_found", message: "加密大对象不存在或已过期" } }, 404);
        }
        if (meta.expiresAt <= now) {
          let r2Deleted = true;
          try {
            await this.env.BLOBS.delete(`blobs/${blobId}`);
          } catch {
            r2Deleted = false;
          }
          if (r2Deleted) {
            this.store.blobDelete(blobId);
          }
          return jsonResponse({ error: { code: "not_found", message: "加密大对象已过期" } }, 404);
        }
        const obj = await this.env.BLOBS.get(`blobs/${blobId}`);
        if (!obj) {
          this.store.blobDelete(blobId);
          return jsonResponse({ error: { code: "not_found", message: "加密大对象已缺失" } }, 404);
        }
        const body = obj.body ?? (await obj.arrayBuffer());
        return new Response(body, {
          status: 200,
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": String(meta.size),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Pigeon-Blob-Sha256": meta.sha256,
            ...CORS_HEADERS,
          },
        });
      }

      if (path === "/ws") {
        if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
          return jsonResponse({ error: { code: "upgrade_required", message: "需要 WebSocket 升级请求" } }, 426);
        }
        return await this.handleWebSocketUpgrade(config);
      }

      return jsonResponse({ error: { code: "not_found", message: "未找到接口" } }, 404);
    } catch (err) {
      if (err instanceof RelayError) {
        const retrySecs =
          typeof err.extra?.retryAfterSecs === "number" && Number.isFinite(err.extra.retryAfterSecs)
            ? Math.max(1, Math.ceil(err.extra.retryAfterSecs))
            : null;
        return jsonResponse(
          { error: { code: err.code, message: err.message } },
          err.httpStatus,
          retrySecs !== null ? { "Retry-After": String(retrySecs) } : undefined,
        );
      }
      return jsonResponse({ error: { code: "internal", message: "服务内部错误" } }, 500);
    }
  }

  private async handleWebSocketUpgrade(config: RelayConfig): Promise<Response> {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const now = Date.now();
    const nonce = this.issueNonce(config, now);
    await this.ensureCleanupAlarm();

    this.ctx.acceptWebSocket(server);
    this.setAttachment(server, { nonce, fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });

    sendJson(server, {
      type: "hello",
      server_name: config.serverName,
      nonce,
      requires_secret: config.relaySecret !== null,
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") {
      sendJson(ws, { type: "error", code: "bad_frame", message: "仅支持 JSON 文本帧" });
      return;
    }

    let config: RelayConfig;
    try {
      config = this.requireConfig();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "中继配置无效";
      sendJson(ws, { type: "error", code: "bad_config", message: msg });
      return;
    }

    if (config.allowedFprs) {
      this.enforceAllowedFprsOnAllSockets(config.allowedFprs);
    }

    if (encoder.encode(message).byteLength > config.maxFrameBytes) {
      sendJson(ws, { type: "error", code: "payload_too_large", message: "消息帧超出大小上限" });
      return;
    }

    let frame: Record<string, unknown>;
    try {
      const parsed = JSON.parse(message);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("bad_frame");
      }
      frame = parsed as Record<string, unknown>;
    } catch {
      sendJson(ws, { type: "error", code: "bad_frame", message: "JSON 格式错误" });
      return;
    }

    const now = Date.now();
    const type = typeof frame.type === "string" ? frame.type : "";
    const safeOp = type && [...type].length <= 64 ? type : undefined;
    const safeReqId = typeof frame.req_id === "string" && [...frame.req_id].length <= 64 ? frame.req_id : undefined;
    const safeMsgId = typeof frame.msg_id === "string" && [...frame.msg_id].length <= MAX_MSG_ID_LEN ? frame.msg_id : undefined;
    const envelopeExtra: Record<string, unknown> =
      safeOp === "directory_list" ||
      safeOp === "device_list" ||
      safeOp === "device_rename" ||
      safeOp === "device_revoke" ||
      safeOp === "set_push_webhook" ||
      safeOp === "queue_stats"
        ? { op: safeOp, ...(safeReqId !== undefined ? { req_id: safeReqId } : {}) }
        : safeOp === "send" || safeOp === "sync_send"
          ? { op: safeOp, ...(safeMsgId !== undefined ? { msg_id: safeMsgId } : {}) }
          : {};
    if (!this.consumeRateBudget(ws, type === "ack", now)) {
      sendJson(ws, {
        type: "error",
        code: "rate_limited",
        message: type === "ack" ? "确认帧过于频繁" : "发送过于频繁",
        ...envelopeExtra,
      });
      return;
    }

    try {
      switch (type) {
        case "ping": {
          sendJson(ws, { type: "pong" });
          return;
        }
        case "register": {
          await this.handleRegister(ws, config, frame, now);
          return;
        }
        case "auth": {
          await this.handleAuth(ws, config, frame, now);
          return;
        }
        case "resume": {
          await this.handleResume(ws, config, frame, now);
          return;
        }
        case "update_bundle": {
          await this.handleUpdateBundle(ws, config, frame, now);
          return;
        }
        case "send": {
          await this.handleSend(ws, config, frame, now);
          return;
        }
        case "sync_send": {
          await this.handleSyncSend(ws, config, frame, now);
          return;
        }
        case "ack": {
          this.handleAck(ws, config, frame, now);
          return;
        }
        case "group_create": {
          this.handleGroupCreate(ws, config, frame, now);
          return;
        }
        case "group_add": {
          this.handleGroupAdd(ws, config, frame);
          return;
        }
        case "group_leave": {
          this.handleGroupLeave(ws, config, frame);
          return;
        }
        case "presence": {
          this.handlePresence(ws, config, frame);
          return;
        }
        case "key_lookup": {
          this.handleKeyLookup(ws, config, frame);
          return;
        }
        case "set_discoverable": {
          this.handleSetDiscoverable(ws, config, frame, now);
          return;
        }
        case "directory_list": {
          await this.handleDirectoryList(ws, config, frame, now);
          return;
        }
        case "device_list": {
          this.handleDeviceList(ws, config, frame);
          return;
        }
        case "device_rename": {
          this.handleDeviceRename(ws, config, frame, now);
          return;
        }
        case "device_revoke": {
          this.handleDeviceRevoke(ws, config, frame);
          return;
        }
        case "set_push_webhook": {
          this.handleSetPushWebhook(ws, config, frame);
          return;
        }
        case "queue_stats": {
          this.handleQueueStats(ws, config, frame);
          return;
        }
        default: {
          sendJson(ws, { type: "error", code: "bad_frame", message: `未知帧类型: ${type}` });
        }
      }
    } catch (err) {
      if (err instanceof RelayError) {
        sendJson(ws, {
          type: "error",
          code: err.code,
          message: err.message,
          ...envelopeExtra,
          ...(err.extra ?? {}),
        });
      } else {
        sendJson(ws, {
          type: "error",
          code: "internal",
          message: "服务内部错误",
          ...envelopeExtra,
        });
      }
    }
  }

  private parseOptionalDiscoverable(frame: Record<string, unknown>, op?: string): boolean | undefined {
    if (frame.discoverable === undefined) return undefined;
    if (typeof frame.discoverable !== "boolean") {
      throw new RelayError("bad_frame", "discoverable 字段必须为布尔值", 400, op ? { op } : undefined);
    }
    return frame.discoverable;
  }

  private async resolveActiveDirectoryMeta(
    fingerprint: string,
    publicKey: string,
    now: number,
  ): Promise<DirectoryKeyMeta | null> {
    let cached = this.displayNameCache.get(fingerprint);
    const primaryStillValid =
      cached &&
      (cached.meta.primaryExpiresAtMs === null || cached.meta.primaryExpiresAtMs > now);
    const needsRecheck =
      !cached ||
      cached.publicKey !== publicKey ||
      (primaryStillValid &&
        cached.meta.recheckAtMs !== null &&
        cached.meta.recheckAtMs <= now);
    if (needsRecheck) {
      const meta = await inspectDirectoryKeyMeta(publicKey, fingerprint, new Date(now));
      cached = { publicKey, meta };
      this.displayNameCache.set(fingerprint, cached);
    }
    const { meta } = cached!;
    if (meta.invalid || meta.revoked) return null;
    if (meta.primaryExpiresAtMs !== null && meta.primaryExpiresAtMs <= now) return null;
    return meta;
  }

  private async handleRegister(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    const att = this.getAttachment(ws);
    if (att.fpr) {
      throw new RelayError("already_authed", "当前连接已完成认证，禁止重复握手", 400, { op: "register" });
    }
    const requestedDiscoverable = this.parseOptionalDiscoverable(frame, "register");
    const { deviceId, deviceName } = this.parseOptionalDeviceMeta(frame, "register");
    if (config.relaySecret !== null) {
      const provided = typeof frame.secret === "string" ? frame.secret.trim() : "";
      if (!provided || !(await constantTimeSecretEqual(provided, config.relaySecret))) {
        throw new RelayError("bad_secret", "中继口令不正确", 403);
      }
    }

    const claimedFpr = normalizeFpr(typeof frame.fingerprint === "string" ? frame.fingerprint : "");
    if (!isValidFpr(claimedFpr)) {
      throw new RelayError("bad_key", "指纹格式无效");
    }
    if (!this.isFprAllowed(config, claimedFpr)) {
      throw new RelayError("not_allowed", "你的指纹不在该中继白名单内", 403);
    }

    const publicKey = typeof frame.public_key === "string" ? frame.public_key : "";
    let parsedKey: Awaited<ReturnType<typeof parseAndValidatePublicKeyActive>>;
    try {
      parsedKey = await parseAndValidatePublicKeyActive(publicKey, new Date(now));
    } catch (err) {
      throw new RelayError("bad_key", err instanceof Error ? err.message : "公钥无效");
    }
    if (parsedKey.fingerprint !== claimedFpr) {
      throw new RelayError("fpr_mismatch", "指纹与公钥不符");
    }

    const bundleRaw = typeof frame.bundle === "string" && frame.bundle.trim() ? frame.bundle.trim() : null;
    let bundleInfo: ValidatedBundleInfo | null = null;
    if (bundleRaw !== null) {
      try {
        bundleInfo = await validateBundle(bundleRaw, parsedKey.fingerprint, new Date(now));
      } catch (err) {
        throw new RelayError("bad_bundle", err instanceof Error ? err.message : "密钥束无效");
      }
    }

    if (!att.nonce) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_nonce", "挑战已失效，请重试", now);
      return;
    }

    const sigB64 = typeof frame.sig_b64 === "string" ? frame.sig_b64 : "";
    const sigOk = await verifyDetachedSignature(
      parsedKey.normalizedKey,
      sigB64,
      authPayload("pigeon-register", parsedKey.fingerprint, att.nonce),
      new Date(now),
    );
    if (!sigOk) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_sig", "注册签名验证失败", now);
      return;
    }

    // P2-01 & P1-05: 在最终 SQLite 事务前先异步预计算随机令牌哈希，再单事务原子提交 nonce、设备、单调密钥束/账号与会话
    const { token, tokenHash } = await this.precomputeSessionToken();
    const commit = this.store.registerCommitAtomic({
      fpr: parsedKey.fingerprint,
      publicKey: parsedKey.normalizedKey,
      incomingBundle: bundleRaw !== null && bundleInfo !== null ? { raw: bundleRaw, meta: bundleInfo } : null,
      discoverable: requestedDiscoverable,
      deviceId,
      deviceName,
      maxDevices: MAX_DEVICES_PER_ACCOUNT,
      nonce: att.nonce,
      tokenHash,
      now,
    });
    if (!commit.ok) {
      if (commit.reason === "too_many_devices") {
        throw new RelayError(
          "too_many_devices",
          `当前账号已登记设备数量达到上限（最多 ${MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备`,
          400,
          { op: "register" },
        );
      }
      if (commit.reason === "bad_bundle") {
        throw new RelayError("bad_bundle", commit.message, 400, { op: "register" });
      }
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_nonce", "挑战已过期或已被使用，请重试", now);
      return;
    }

    this.setAttachment(ws, { nonce: "", fpr: parsedKey.fingerprint, deviceId: commit.deviceId, inFlight: [], lastFlushedId: 0 });
    const devRow = commit.deviceId ? this.store.deviceGet(parsedKey.fingerprint, commit.deviceId) : null;
    const pushEnabled = Boolean(devRow?.pushUrl);
    const blobBypassEnabled = Boolean(this.env.BLOBS);
    const qUsage = this.store.queueUsage(parsedKey.fingerprint, now, commit.deviceId);
    sendJson(ws, {
      type: "register_ok",
      token,
      discoverable: commit.discoverable,
      directory_enabled: config.allowDirectory,
      device_sync_enabled: true,
      push_wakeup_enabled: true,
      push_enabled: pushEnabled,
      ...(pushEnabled && devRow?.pushKind ? { push_kind: devRow.pushKind } : {}),
      blob_bypass_enabled: blobBypassEnabled,
      blob_max_bytes: blobBypassEnabled ? Math.min(config.blobMaxBytes, config.blobMaxTotalBytes) : 0,
      queue_stats: {
        count: qUsage.count,
        max_count: config.queueMax,
        bytes: qUsage.bytes,
        max_bytes: config.maxQueueBytesPerRecipient,
      },
      device_id: commit.deviceId,
      device_count: commit.deviceCount,
      ...(commit.bundleMeta ? { bundle_gen: commit.bundleMeta.generation, bundle_hash: commit.bundleMeta.hash } : {}),
    });

    if (commit.deviceCreated) {
      this.broadcastDevicesChanged(config, parsedKey.fingerprint, commit.deviceCount, ws);
    }
    this.pushGroupStates(ws, parsedKey.fingerprint);
    this.flushQueue(ws, parsedKey.fingerprint, commit.deviceId, now);
  }

  private async handleAuth(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    const att = this.getAttachment(ws);
    if (att.fpr) {
      throw new RelayError("already_authed", "当前连接已完成认证，禁止重复握手", 400, { op: "auth" });
    }
    const requestedDiscoverable = this.parseOptionalDiscoverable(frame, "auth");
    const { deviceId, deviceName } = this.parseOptionalDeviceMeta(frame, "auth");
    const fpr = normalizeFpr(typeof frame.fingerprint === "string" ? frame.fingerprint : "");
    if (!isValidFpr(fpr)) {
      throw new RelayError("bad_key", "指纹格式无效", 400, { op: "auth" });
    }
    if (!this.isFprAllowed(config, fpr)) {
      throw new RelayError("not_allowed", "你的指纹不在该中继白名单内", 403, { op: "auth" });
    }

    const storedKey = this.store.accountGet(fpr);
    if (!storedKey) {
      // 关键：不消费 att.nonce，以便 RelayClient 能在单次 WS 往返内直接衔接 register
      sendJson(ws, { type: "error", code: "unknown_account", message: "账号不存在，请先注册", op: "auth" });
      return;
    }

    let parsedStored: Awaited<ReturnType<typeof parseAndValidatePublicKeyActive>>;
    try {
      parsedStored = await parseAndValidatePublicKeyActive(storedKey, new Date(now));
    } catch (err) {
      throw new RelayError("bad_key", err instanceof Error ? err.message : "存储公钥已失效", 400, { op: "auth" });
    }
    if (parsedStored.fingerprint !== fpr) {
      throw new RelayError("bad_key", "存储公钥与指纹不匹配", 400, { op: "auth" });
    }

    if (!att.nonce) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_nonce", "挑战已失效，请重试", now);
      return;
    }

    const sigB64 = typeof frame.sig_b64 === "string" ? frame.sig_b64 : "";
    const sigOk = await verifyDetachedSignature(
      parsedStored.normalizedKey,
      sigB64,
      authPayload("pigeon-auth", fpr, att.nonce),
      new Date(now),
    );
    if (!sigOk) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_sig", "认证签名验证失败", now);
      return;
    }

    const bundleRaw = typeof frame.bundle === "string" && frame.bundle.trim() ? frame.bundle.trim() : null;
    let bundleInfo: ValidatedBundleInfo | null = null;
    if (bundleRaw !== null) {
      try {
        bundleInfo = await validateBundle(bundleRaw, fpr, new Date(now));
      } catch (err) {
        throw new RelayError("bad_bundle", err instanceof Error ? err.message : "密钥束无效", 400, { op: "auth" });
      }
    }

    // P2-01 & P1-05: 预计算随机令牌哈希后单事务原子提交 nonce、设备、单调密钥束/可见性与会话
    const { token, tokenHash } = await this.precomputeSessionToken();
    const commit = this.store.authCommitAtomic({
      fpr,
      incomingBundle: bundleRaw !== null && bundleInfo !== null ? { raw: bundleRaw, meta: bundleInfo } : null,
      discoverable: requestedDiscoverable,
      deviceId,
      deviceName,
      maxDevices: MAX_DEVICES_PER_ACCOUNT,
      nonce: att.nonce,
      tokenHash,
      now,
    });
    if (!commit.ok) {
      if (commit.reason === "unknown_account") {
        sendJson(ws, { type: "error", code: "unknown_account", message: "账号不存在，请先注册", op: "auth" });
        return;
      }
      if (commit.reason === "too_many_devices") {
        throw new RelayError(
          "too_many_devices",
          `当前账号已登记设备数量达到上限（最多 ${MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备`,
          400,
          { op: "auth" },
        );
      }
      if (commit.reason === "bad_bundle") {
        throw new RelayError("bad_bundle", commit.message, 400, { op: "auth" });
      }
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_nonce", "挑战已过期或已被使用，请重试", now);
      return;
    }

    this.setAttachment(ws, { nonce: "", fpr, deviceId: commit.deviceId, inFlight: [], lastFlushedId: 0 });
    const authDevRow = commit.deviceId ? this.store.deviceGet(fpr, commit.deviceId) : null;
    const authPushEnabled = Boolean(authDevRow?.pushUrl);
    const authBlobEnabled = Boolean(this.env.BLOBS);
    const authQueueUsage = this.store.queueUsage(fpr, now, commit.deviceId);
    sendJson(ws, {
      type: "auth_ok",
      token,
      queued: commit.queued,
      discoverable: commit.discoverable,
      directory_enabled: config.allowDirectory,
      device_sync_enabled: true,
      push_wakeup_enabled: true,
      push_enabled: authPushEnabled,
      ...(authPushEnabled && authDevRow?.pushKind ? { push_kind: authDevRow.pushKind } : {}),
      blob_bypass_enabled: authBlobEnabled,
      blob_max_bytes: authBlobEnabled ? Math.min(config.blobMaxBytes, config.blobMaxTotalBytes) : 0,
      queue_stats: {
        count: authQueueUsage.count,
        max_count: config.queueMax,
        bytes: authQueueUsage.bytes,
        max_bytes: config.maxQueueBytesPerRecipient,
      },
      device_id: commit.deviceId,
      device_count: commit.deviceCount,
      ...(commit.bundleMeta ? { bundle_gen: commit.bundleMeta.generation, bundle_hash: commit.bundleMeta.hash } : {}),
    });

    if (commit.deviceCreated) {
      this.broadcastDevicesChanged(config, fpr, commit.deviceCount, ws);
    }
    this.pushGroupStates(ws, fpr);
    this.flushQueue(ws, fpr, commit.deviceId, now);
  }

  private async handleUpdateBundle(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    const fpr = this.requireAuthedAllowed(ws, config);
    const bundleRaw = typeof frame.bundle === "string" && frame.bundle.trim() ? frame.bundle.trim() : "";
    if (!bundleRaw) {
      throw new RelayError("bad_bundle", "缺少密钥束内容", 400, { op: "update_bundle" });
    }
    let bundleInfo: ValidatedBundleInfo;
    try {
      bundleInfo = await validateBundle(bundleRaw, fpr, new Date(now));
    } catch (err) {
      throw new RelayError("bad_bundle", err instanceof Error ? err.message : "密钥束无效", 400, {
        op: "update_bundle",
      });
    }
    const res = this.store.accountUpdateBundleMonotonic(fpr, bundleRaw, bundleInfo, now);
    if (!res.ok) {
      throw new RelayError(res.reason, res.message, 400, { op: "update_bundle" });
    }
    sendJson(ws, {
      type: "bundle_ok",
      generation: res.bundleMeta.generation,
      hash: res.bundleMeta.hash,
    });
  }

  private async handleResume(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    if (this.getAttachment(ws).fpr) {
      throw new RelayError("already_authed", "当前连接已完成认证，禁止重复握手", 400, { op: "resume" });
    }
    const requestedDiscoverable = this.parseOptionalDiscoverable(frame, "resume");
    const { deviceId: requestedDeviceId, deviceName } = this.parseOptionalDeviceMeta(frame, "resume");
    const token = typeof frame.token === "string" ? frame.token.trim() : "";
    if (!token) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_token", "会话已失效，请重新认证", now);
      return;
    }

    const tokenHash = await sha256Hex(token);
    const session = this.store.sessionGet(tokenHash);
    if (!session) {
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_token", "会话已失效，请重新认证", now);
      return;
    }
    const fpr = session.fingerprint;

    if (!this.isFprAllowed(config, fpr)) {
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(fpr);
      throw new RelayError("not_allowed", "你的指纹不在该中继白名单内", 403);
    }

    const storedKey = this.store.accountGet(fpr);
    if (!storedKey) {
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(fpr);
      this.replyAuthErrorWithFreshNonce(ws, config, "bad_token", "会话关联账号不存在，请重新认证", now);
      return;
    }

    try {
      const active = await parseAndValidatePublicKeyActive(storedKey, new Date(now));
      if (active.fingerprint !== fpr) {
        this.store.sessionDelete(tokenHash);
        this.store.sessionDeleteForFpr(fpr);
        this.replyAuthErrorWithFreshNonce(ws, config, "bad_token", "存储公钥与会话指纹不匹配，请重新认证", now);
        return;
      }
    } catch (err) {
      // F-02 对齐：恢复会话时复检存储公钥活性，吊销或过期立即作废全部旧会话并下发新挑战
      this.store.sessionDelete(tokenHash);
      this.store.sessionDeleteForFpr(fpr);
      this.replyAuthErrorWithFreshNonce(
        ws,
        config,
        "bad_token",
        err instanceof Error ? err.message : "存储公钥已吊销或过期，请重新认证",
        now,
      );
      return;
    }

    const commit = this.store.resumeCommitAtomic({
      tokenHash,
      fpr,
      sessionDeviceId: session.deviceId,
      requestedDeviceId,
      deviceName,
      discoverable: requestedDiscoverable,
      maxDevices: MAX_DEVICES_PER_ACCOUNT,
      now,
    });
    if (!commit.ok) {
      if (commit.reason === "too_many_devices") {
        throw new RelayError(
          "too_many_devices",
          `当前账号已登记设备数量达到上限（最多 ${MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备`,
          400,
          { op: "resume" },
        );
      }
      this.replyAuthErrorWithFreshNonce(
        ws,
        config,
        "bad_token",
        commit.reason === "bad_token" ? commit.message : "会话已失效，请重新认证",
        now,
      );
      return;
    }

    this.setAttachment(ws, { nonce: "", fpr, deviceId: commit.deviceId, inFlight: [], lastFlushedId: 0 });
    const authDevRow = commit.deviceId ? this.store.deviceGet(fpr, commit.deviceId) : null;
    const authPushEnabled = Boolean(authDevRow?.pushUrl);
    const resumeBlobEnabled = Boolean(this.env.BLOBS);
    const resumeQueueUsage = this.store.queueUsage(fpr, now, commit.deviceId);
    sendJson(ws, {
      type: "auth_ok",
      token,
      queued: commit.queued,
      discoverable: commit.discoverable,
      directory_enabled: config.allowDirectory,
      device_sync_enabled: true,
      push_wakeup_enabled: true,
      push_enabled: authPushEnabled,
      ...(authPushEnabled && authDevRow?.pushKind ? { push_kind: authDevRow.pushKind } : {}),
      blob_bypass_enabled: resumeBlobEnabled,
      blob_max_bytes: resumeBlobEnabled ? Math.min(config.blobMaxBytes, config.blobMaxTotalBytes) : 0,
      queue_stats: {
        count: resumeQueueUsage.count,
        max_count: config.queueMax,
        bytes: resumeQueueUsage.bytes,
        max_bytes: config.maxQueueBytesPerRecipient,
      },
      device_id: commit.deviceId,
      device_count: commit.deviceCount,
      ...(commit.bundleMeta ? { bundle_gen: commit.bundleMeta.generation, bundle_hash: commit.bundleMeta.hash } : {}),
    });

    if (commit.deviceCreated) {
      this.broadcastDevicesChanged(config, fpr, commit.deviceCount, ws);
    }
    this.pushGroupStates(ws, fpr);
    this.flushQueue(ws, fpr, commit.deviceId, now);
  }

  private async handleSend(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    const from = this.requireAuthedAllowed(ws, config);
    const msgId = typeof frame.msg_id === "string" ? frame.msg_id.trim() : "";
    if (!msgId || msgId.length > MAX_MSG_ID_LEN) {
      throw new RelayError("bad_msg_id", "消息 ID 格式无效", 400, { op: "send" });
    }

    const rawBlocks = frame.blocks;
    if (!Array.isArray(rawBlocks) || rawBlocks.length === 0 || rawBlocks.length > config.maxBlocks) {
      throw new RelayError("bad_blocks", `密文块数量须在 1–${config.maxBlocks} 之间`, 400, {
        op: "send",
        msg_id: msgId,
      });
    }
    const blocks: string[] = [];
    for (const item of rawBlocks) {
      if (typeof item !== "string" || encoder.encode(item).byteLength > config.maxBlockBytes) {
        throw new RelayError("bad_blocks", "单个密文块格式无效或过大", 400, { op: "send", msg_id: msgId });
      }
      blocks.push(item);
    }

    const toRaw = typeof frame.to === "string" ? frame.to.trim().toLowerCase() : "";
    const isGroup = toRaw.startsWith("g_");
    const toNorm = isGroup ? toRaw : normalizeFpr(toRaw);

    let recipients: string[];
    let groupId: string | null = null;

    if (isGroup) {
      const group = this.store.groupGet(toNorm);
      if (!group) {
        throw new RelayError("unknown_group", "群组不存在", 400, { op: "send", msg_id: msgId, target: toNorm });
      }
      const members = this.store.groupMembers(toNorm);
      if (!members.includes(from)) {
        throw new RelayError("not_member", "你不是群成员", 400, { op: "send", msg_id: msgId, target: toNorm });
      }
      groupId = toNorm;
      recipients = members.filter((m) => m !== from && this.isFprAllowed(config, m));
    } else {
      if (!isValidFpr(toNorm)) {
        throw new RelayError("bad_target", "目标指纹格式错误", 400, { op: "send", msg_id: msgId, target: toNorm });
      }
      if (!this.isFprAllowed(config, toNorm)) {
        throw new RelayError("target_not_allowed", "对方指纹不在该中继白名单内", 403, {
          op: "send",
          msg_id: msgId,
          target: toNorm,
        });
      }
      if (!this.store.accountGet(toNorm)) {
        throw new RelayError("target_unknown_account", "对方未在此中继注册", 404, {
          op: "send",
          msg_id: msgId,
          target: toNorm,
        });
      }
      recipients = [toNorm];
    }

    // 按收件人解析全部目标设备槽：已登记设备全量扇出；无登记设备或存在在线旧版无设备ID连接时同时投递 ""
    const onlineLegacyRecipients = new Set<string>();
    const recipientSet = new Set(recipients);
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (att.fpr && att.deviceId === "" && recipientSet.has(att.fpr) && this.isFprAllowed(config, att.fpr)) {
        onlineLegacyRecipients.add(att.fpr);
      }
    }

    const expiresAt = now + config.queueTtlSecs * 1000;
    const queueItems: Array<{
      toFpr: string;
      toDeviceId: string;
      fromFpr: string;
      fromDeviceId: string;
      groupId: string | null;
      msgId: string;
      blocks: string[];
      kind: "msg";
      createdAt: number;
      expiresAt: number;
    }> = [];
    for (const recipient of recipients) {
      const regDevices = this.store.deviceList(recipient).map((d) => d.deviceId);
      const targetDevices =
        regDevices.length === 0
          ? [""]
          : onlineLegacyRecipients.has(recipient)
            ? [...regDevices, ""]
            : regDevices;
      for (const devId of targetDevices) {
        queueItems.push({
          toFpr: recipient,
          toDeviceId: devId,
          fromFpr: from,
          fromDeviceId: this.getAttachment(ws).deviceId,
          groupId,
          msgId,
          blocks,
          kind: "msg",
          createdAt: now,
          expiresAt,
        });
      }
    }

    const batch = this.store.queuePushBatchAtomic(
      queueItems,
      {
        queueMax: config.queueMax,
        maxQueueBytesPerRecipient: config.maxQueueBytesPerRecipient,
      },
      now,
      { allowPartialPerRecipient: true },
    );
    if (!batch.ok) {
      throw new RelayError("queue_full", "对方离线消息队列已满", 400, {
        op: "send",
        msg_id: msgId,
        target: toNorm,
        failed_target: batch.fullRecipient,
      });
    }

    // 仅在 SQLite 事务成功提交后再调度清理闹钟、推送在线连接并返回 sent_ack
    await this.ensureCleanupAlarm();
    const liveByRecipient = new Map<string, boolean>();
    for (const r of recipients) liveByRecipient.set(r, false);
    const senderDeviceId = this.getAttachment(ws).deviceId;
    for (const pushed of batch.results) {
      const delivered = this.deliverLiveMessage(
        config,
        pushed.toFpr,
        pushed.toDeviceId,
        {
          queueId: pushed.id,
          from,
          fromDeviceId: senderDeviceId,
          groupId,
          msgId,
          blocks,
          kind: "msg",
          createdAt: pushed.createdAt,
        },
        now,
      );
      if (delivered) {
        liveByRecipient.set(pushed.toFpr, true);
      } else if (pushed.toDeviceId && !pushed.duplicate) {
        // 仅在真实 "msg" 首次离线入队且目标设备未在线收件时，按 15s 原子冷却触发零明文唤醒推送
        const wakeup = this.store.deviceClaimPushWakeup(
          pushed.toFpr,
          pushed.toDeviceId,
          now,
          PUSH_COOLDOWN_MS,
        );
        if (wakeup) {
          const kind: PushKind =
            wakeup.pushKind === "bark" ||
            wakeup.pushKind === "ntfy" ||
            wakeup.pushKind === "unifiedpush"
              ? wakeup.pushKind
              : "webhook";
          const targetFpr = pushed.toFpr;
          const targetDeviceId = pushed.toDeviceId;
          const targetPushUrl = wakeup.pushUrl;
          const targetPushKind = wakeup.pushKind;
          this.ctx.waitUntil(
            dispatchZeroPlaintextWakeupDetailed(targetPushUrl, kind)
              .then((res) => {
                if (res.gone) {
                  this.store.deviceClearPushIfUrlMatches(
                    targetFpr,
                    targetDeviceId,
                    targetPushUrl,
                    targetPushKind,
                  );
                }
              })
              .catch(() => {}),
          );
        }
      }
    }

    const unreachedRecipients = new Set(recipients.filter((r) => !liveByRecipient.get(r)));
    const anyQueued = unreachedRecipients.size > 0;
    if (anyQueued) {
      const notifyIds = batch.results.filter((r) => unreachedRecipients.has(r.toFpr)).map((r) => r.id);
      this.store.queueMarkNotifySender(notifyIds);
    }

    sendJson(ws, { type: "sent_ack", msg_id: msgId, to: toNorm, queued: anyQueued });
  }

  private async handleSyncSend(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    const from = this.requireAuthedAllowed(ws, config);
    const senderAtt = this.getAttachment(ws);
    if (!senderAtt.deviceId) {
      throw new RelayError("device_required", "当前会话未绑定设备 ID，无法发送多端同步帧", 400, {
        op: "sync_send",
      });
    }

    const msgId = typeof frame.msg_id === "string" ? frame.msg_id.trim() : "";
    if (!msgId || msgId.length > MAX_MSG_ID_LEN) {
      throw new RelayError("bad_msg_id", "消息 ID 格式无效", 400, { op: "sync_send" });
    }

    const rawBlocks = frame.blocks;
    if (!Array.isArray(rawBlocks) || rawBlocks.length === 0 || rawBlocks.length > config.maxBlocks) {
      throw new RelayError("bad_blocks", `密文块数量须在 1–${config.maxBlocks} 之间`, 400, {
        op: "sync_send",
        msg_id: msgId,
      });
    }
    const blocks: string[] = [];
    for (const item of rawBlocks) {
      if (typeof item !== "string" || encoder.encode(item).byteLength > config.maxBlockBytes) {
        throw new RelayError("bad_blocks", "单个密文块格式无效或过大", 400, {
          op: "sync_send",
          msg_id: msgId,
        });
      }
      blocks.push(item);
    }

    let targets: string[];
    // P2-02: 仅省略 target_device_id 属性时允许兄弟广播；显式 null / 空字符串 / 非法值一律拒收 bad_frame（零入队）
    const explicitTarget =
      Object.prototype.hasOwnProperty.call(frame, "target_device_id") && frame.target_device_id !== undefined;
    if (explicitTarget) {
      if (typeof frame.target_device_id !== "string" || !isValidDeviceId(frame.target_device_id)) {
        throw new RelayError("bad_frame", "target_device_id 格式无效", 400, {
          op: "sync_send",
          msg_id: msgId,
        });
      }
      const targetId = frame.target_device_id;
      if (targetId === senderAtt.deviceId) {
        throw new RelayError("bad_target", "不能向当前设备自身发送同步帧", 400, {
          op: "sync_send",
          msg_id: msgId,
          target_device_id: targetId,
        });
      }
      if (!this.store.deviceGet(from, targetId)) {
        throw new RelayError("unknown_device", "目标设备不存在或已被移除", 404, {
          op: "sync_send",
          msg_id: msgId,
          target_device_id: targetId,
        });
      }
      targets = [targetId];
    } else {
      targets = this.store
        .deviceList(from)
        .map((d) => d.deviceId)
        .filter((d) => d !== senderAtt.deviceId);
    }

    if (targets.length === 0) {
      sendJson(ws, { type: "sync_ack", msg_id: msgId, delivered: 0, queued: 0 });
      return;
    }

    const expiresAt = now + config.queueTtlSecs * 1000;
    const batch = this.store.queuePushBatchAtomic(
      targets.map((devId) => ({
        toFpr: from,
        toDeviceId: devId,
        fromFpr: from,
        fromDeviceId: senderAtt.deviceId,
        groupId: null,
        msgId,
        blocks,
        kind: "sync" as const,
        createdAt: now,
        expiresAt,
      })),
      {
        queueMax: config.queueMax,
        maxQueueBytesPerRecipient: config.maxQueueBytesPerRecipient,
      },
      now,
      { allowPartialPerRecipient: !explicitTarget && targets.length >= 2 },
    );
    if (!batch.ok) {
      throw new RelayError("queue_full", "目标设备同步队列已满", 400, {
        op: "sync_send",
        msg_id: msgId,
        target_device_id: batch.fullDeviceId,
      });
    }

    await this.ensureCleanupAlarm();
    let delivered = 0;
    let queued = 0;
    for (const pushed of batch.results) {
      const ok = this.deliverLiveMessage(
        config,
        from,
        pushed.toDeviceId,
        {
          queueId: pushed.id,
          from,
          fromDeviceId: senderAtt.deviceId,
          groupId: null,
          msgId,
          blocks,
          kind: "sync",
        },
        now,
      );
      if (ok) delivered += 1;
      else queued += 1;
    }

    sendJson(ws, { type: "sync_ack", msg_id: msgId, delivered, queued });
  }

  private handleDeviceList(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const reqId =
      frame.req_id === undefined
        ? undefined
        : typeof frame.req_id === "string" && [...frame.req_id].length <= 64
          ? frame.req_id
          : null;
    if (reqId === null) {
      throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "device_list" });
    }
    const errExtra = (): Record<string, unknown> => ({
      op: "device_list",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });
    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...errExtra() });
      }
      throw err;
    }
    const currentDeviceId = this.getAttachment(ws).deviceId;

    const onlineDeviceIds = new Set<string>();
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (att.fpr === from && att.deviceId && this.isFprAllowed(config, att.fpr)) {
        onlineDeviceIds.add(att.deviceId);
      }
    }

    const devices = this.store.deviceList(from).map((d) => ({
      device_id: d.deviceId,
      device_name: d.deviceName,
      online: onlineDeviceIds.has(d.deviceId),
      created_at: d.createdAt,
      last_seen_at: d.lastSeenAt,
      is_current: currentDeviceId !== "" && d.deviceId === currentDeviceId,
    }));

    devices.sort((a, b) => {
      if (a.is_current !== b.is_current) return a.is_current ? -1 : 1;
      if (a.online !== b.online) return a.online ? -1 : 1;
      if (a.last_seen_at !== b.last_seen_at) return b.last_seen_at - a.last_seen_at;
      return a.device_id < b.device_id ? -1 : a.device_id > b.device_id ? 1 : 0;
    });

    sendJson(ws, {
      type: "devices",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      devices,
    });
  }

  private handleDeviceRename(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): void {
    const reqId =
      frame.req_id === undefined
        ? undefined
        : typeof frame.req_id === "string" && [...frame.req_id].length <= 64
          ? frame.req_id
          : null;
    if (reqId === null) {
      throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "device_rename" });
    }
    const errExtra = (): Record<string, unknown> => ({
      op: "device_rename",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });
    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...errExtra() });
      }
      throw err;
    }
    const currentDeviceId = this.getAttachment(ws).deviceId;

    let targetId = currentDeviceId;
    if (frame.device_id !== undefined) {
      if (typeof frame.device_id !== "string" || !isValidDeviceId(frame.device_id)) {
        throw new RelayError("bad_frame", "device_id 格式无效", 400, errExtra());
      }
      targetId = frame.device_id;
    }
    if (!targetId) {
      throw new RelayError("device_required", "当前会话未绑定设备 ID", 400, errExtra());
    }
    if (typeof frame.device_name !== "string") {
      throw new RelayError("bad_frame", "device_name 必须为字符串", 400, errExtra());
    }
    const cleanName = sanitizeDeviceName(frame.device_name);
    if (!this.store.deviceRename(from, targetId, cleanName, now)) {
      throw new RelayError("unknown_device", "目标设备不存在", 404, errExtra());
    }

    sendJson(ws, {
      type: "device_ok",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      op: "device_rename",
      device_id: targetId,
      device_name: cleanName,
    });
  }

  private handleDeviceRevoke(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const reqId =
      frame.req_id === undefined
        ? undefined
        : typeof frame.req_id === "string" && [...frame.req_id].length <= 64
          ? frame.req_id
          : null;
    if (reqId === null) {
      throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "device_revoke" });
    }
    const errExtra = (): Record<string, unknown> => ({
      op: "device_revoke",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });
    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...errExtra() });
      }
      throw err;
    }
    const currentDeviceId = this.getAttachment(ws).deviceId;

    if (typeof frame.device_id !== "string" || !isValidDeviceId(frame.device_id)) {
      throw new RelayError("bad_frame", "device_id 格式无效", 400, errExtra());
    }
    const targetId = frame.device_id;
    if (currentDeviceId && targetId === currentDeviceId) {
      throw new RelayError("cannot_revoke_self", "不能移除当前正在使用的设备", 400, errExtra());
    }

    const res = this.store.deviceRevokeAtomic(from, targetId);
    if (!res.ok) {
      throw new RelayError("unknown_device", "目标设备不存在或已被移除", 404, errExtra());
    }

    this.disconnectDeviceSockets(from, targetId);
    this.broadcastDevicesChanged(config, from, res.deviceCount, ws);
    sendJson(ws, {
      type: "device_ok",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      op: "device_revoke",
      device_id: targetId,
      device_count: res.deviceCount,
    });
  }

  private handleSetPushWebhook(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const reqId =
      frame.req_id === undefined
        ? undefined
        : typeof frame.req_id === "string" && [...frame.req_id].length <= 64
          ? frame.req_id
          : null;
    if (reqId === null) {
      throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "set_push_webhook" });
    }
    const errExtra = (): Record<string, unknown> => ({
      op: "set_push_webhook",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });
    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...errExtra() });
      }
      throw err;
    }
    const currentDeviceId = this.getAttachment(ws).deviceId;
    if (!currentDeviceId) {
      throw new RelayError("device_required", "当前会话未绑定设备 ID，无法配置离线唤醒推送", 400, errExtra());
    }

    const rawUrl = frame.url;
    if (rawUrl === null || (typeof rawUrl === "string" && rawUrl.trim() === "")) {
      if (!this.store.deviceSetPushWebhook(from, currentDeviceId, "", "")) {
        throw new RelayError("unknown_device", "当前设备不存在", 404, errExtra());
      }
      sendJson(ws, {
        type: "push_webhook_ok",
        ...(reqId !== undefined ? { req_id: reqId } : {}),
        enabled: false,
      });
      return;
    }
    if (typeof rawUrl !== "string") {
      throw new RelayError("bad_frame", "url 字段必须为字符串或 null", 400, errExtra());
    }
    const kind = normalizePushKind(frame.kind);
    if (!kind) {
      throw new RelayError("bad_frame", "kind 仅支持 bark、ntfy、unifiedpush 或 webhook", 400, errExtra());
    }
    const checked = validatePushWebhookUrl(rawUrl);
    if (!checked.ok) {
      throw new RelayError("bad_push_url", checked.error, 400, errExtra());
    }
    if (!this.store.deviceSetPushWebhook(from, currentDeviceId, checked.normalizedUrl, kind)) {
      throw new RelayError("unknown_device", "当前设备不存在", 404, errExtra());
    }
    sendJson(ws, {
      type: "push_webhook_ok",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      enabled: true,
      kind,
    });
  }

  private handleQueueStats(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const reqId =
      frame.req_id === undefined
        ? undefined
        : typeof frame.req_id === "string" && [...frame.req_id].length <= 64
          ? frame.req_id
          : null;
    if (reqId === null) {
      throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "queue_stats" });
    }
    const errExtra = (): Record<string, unknown> => ({
      op: "queue_stats",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });
    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...errExtra() });
      }
      throw err;
    }
    const att = this.getAttachment(ws);
    const usage = this.store.queueUsage(from, Date.now(), att.deviceId);
    const blobEnabled = Boolean(this.env.BLOBS);
    sendJson(ws, {
      type: "queue_stats_ok",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      count: usage.count,
      max_count: config.queueMax,
      bytes: usage.bytes,
      max_bytes: config.maxQueueBytesPerRecipient,
      blob_bypass_enabled: blobEnabled,
      blob_max_bytes: blobEnabled ? Math.min(config.blobMaxBytes, config.blobMaxTotalBytes) : 0,
    });
  }

  private notifyDelivered(config: RelayConfig, receipts: DeliveredReceipt[]): void {
    if (receipts.length === 0) return;
    const bySender = new Map<string, DeliveredReceipt[]>();
    for (const r of receipts) {
      let list = bySender.get(r.fromFpr);
      if (!list) {
        list = [];
        bySender.set(r.fromFpr, list);
      }
      list.push(r);
    }
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (!att.fpr) continue;
      const list = bySender.get(att.fpr);
      if (!list) continue;
      if (!this.isFprAllowed(config, att.fpr)) {
        this.disconnectSocketAsNotAllowed(sock);
        continue;
      }
      for (const r of list) {
        sendJson(sock, {
          type: "delivered",
          msg_id: r.msgId,
          to: r.to,
        });
      }
    }
  }

  private handleAck(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): void {
    const from = this.requireAuthedAllowed(ws, config);
    const ids = Array.isArray(frame.ids)
      ? frame.ids.filter((x): x is number => typeof x === "number" && Number.isSafeInteger(x) && x > 0)
      : [];

    const att = this.reconcileInFlight(ws, this.getAttachment(ws), from, this.getAttachment(ws).deviceId, now);
    const beforeLen = att.inFlight.length;
    if (ids.length > 0 && beforeLen > 0) {
      const ackedSet = new Set(ids);
      att.inFlight = att.inFlight.filter((id) => !ackedSet.has(id));
      if (att.inFlight.length !== beforeLen) {
        this.setAttachment(ws, att);
      }
    }
    const removedFromInFlight = beforeLen - att.inFlight.length;

    const { deleted, delivered } = this.store.queueAckWithReceipts(from, ids, now, att.deviceId);
    sendJson(ws, { type: "ack_ok", deleted });
    this.notifyDelivered(config, delivered);

    if (att.inFlight.length < QUEUE_PAGE_SIZE && (deleted > 0 || removedFromInFlight > 0 || beforeLen < QUEUE_PAGE_SIZE)) {
      this.flushQueue(ws, from, att.deviceId, now);
    }
  }

  private handleGroupCreate(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): void {
    const from = this.requireAuthedAllowed(ws, config);
    const name = typeof frame.name === "string" ? frame.name.trim() : "";
    const charLen = [...name].length;
    if (charLen === 0 || charLen > MAX_GROUP_NAME_CHARS) {
      throw new RelayError("bad_name", `群名长度须为 1–${MAX_GROUP_NAME_CHARS}`, 400, { op: "group_create" });
    }

    const rawMembers = Array.isArray(frame.members) ? frame.members : [];
    const memberSet = new Set<string>([from]);
    for (const raw of rawMembers) {
      if (typeof raw !== "string") continue;
      const norm = normalizeFpr(raw);
      if (!isValidFpr(norm)) {
        throw new RelayError("bad_target", "群成员指纹格式错误", 400, { op: "group_create" });
      }
      memberSet.add(norm);
    }
    const all = [...memberSet].sort();
    if (all.length > config.maxGroupMembers) {
      throw new RelayError("too_many_members", "成员数量超出上限", 400, { op: "group_create" });
    }

    for (const m of all) {
      if (!this.isFprAllowed(config, m)) {
        throw new RelayError("target_not_allowed", `${m} 不在该中继白名单内`, 403, {
          op: "group_create",
          target: m,
        });
      }
      if (!this.store.accountGet(m)) {
        throw new RelayError("target_unknown_account", `${m} 未在此中继注册`, 404, {
          op: "group_create",
          target: m,
        });
      }
    }

    const groupId = `g_${randomHex(6)}`;
    this.store.groupCreate(groupId, name, from, all, now);
    this.broadcastGroupState(config, all, { groupId, name, creator: from, members: all });
  }

  private handleGroupAdd(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const from = this.requireAuthedAllowed(ws, config);
    const groupId = typeof frame.group_id === "string" ? frame.group_id.trim().toLowerCase() : "";
    const newMember = normalizeFpr(typeof frame.fpr === "string" ? frame.fpr : "");
    if (!isValidFpr(newMember)) {
      throw new RelayError("bad_target", "目标指纹格式错误", 400, { op: "group_add", group_id: groupId });
    }

    const group = this.store.groupGet(groupId);
    if (!group) {
      throw new RelayError("unknown_group", "群组不存在", 400, { op: "group_add", group_id: groupId });
    }
    const currentMembers = this.store.groupMembers(groupId);
    if (!currentMembers.includes(from)) {
      throw new RelayError("not_member", "你不是群成员", 403, { op: "group_add", group_id: groupId });
    }
    if (!this.isFprAllowed(config, newMember)) {
      throw new RelayError("target_not_allowed", "对方指纹不在该中继白名单内", 403, {
        op: "group_add",
        group_id: groupId,
        target: newMember,
      });
    }
    if (!this.store.accountGet(newMember)) {
      throw new RelayError("target_unknown_account", "对方未在此中继注册", 404, {
        op: "group_add",
        group_id: groupId,
        target: newMember,
      });
    }

    if (!currentMembers.includes(newMember)) {
      if (currentMembers.length + 1 > config.maxGroupMembers) {
        throw new RelayError("too_many_members", "成员数量超出上限", 400, { op: "group_add", group_id: groupId });
      }
      this.store.groupMemberAdd(groupId, newMember);
    }

    const nextMembers = this.store.groupMembers(groupId);
    this.broadcastGroupState(config, nextMembers, {
      groupId,
      name: group.name,
      creator: group.creator,
      members: nextMembers,
    });
  }

  private handleGroupLeave(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    const from = this.requireAuthedAllowed(ws, config);
    const groupId = typeof frame.group_id === "string" ? frame.group_id.trim().toLowerCase() : "";

    const group = this.store.groupGet(groupId);
    if (!group) {
      throw new RelayError("unknown_group", "群组不存在");
    }
    const currentMembers = this.store.groupMembers(groupId);
    if (!currentMembers.includes(from)) {
      throw new RelayError("not_member", "你不是群成员");
    }

    const remaining = this.store.groupMemberRemove(groupId, from);
    const state: GroupSnapshot = {
      groupId,
      name: group.name,
      creator: group.creator,
      members: remaining,
    };
    this.broadcastGroupState(config, [...remaining, from], state);
  }

  private handlePresence(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    this.requireAuthedAllowed(ws, config);
    const requested = Array.isArray(frame.fprs)
      ? frame.fprs.slice(0, MAX_PRESENCE_FPRS).filter((x): x is string => typeof x === "string").map(normalizeFpr)
      : [];

    const liveSet = new Set<string>();
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (att.fpr && this.isFprAllowed(config, att.fpr)) {
        liveSet.add(att.fpr);
      }
    }

    const online = [...new Set(requested.filter((f) => liveSet.has(f)))];
    sendJson(ws, { type: "presence", online });
  }

  private handleKeyLookup(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
  ): void {
    // 严格仅限已认证成员查询，防止陌生人枚举/抓取私人中继公钥，且不泄露已移出白名单的账号
    this.requireAuthedAllowed(ws, config);
    const fpr = normalizeFpr(typeof frame.fingerprint === "string" ? frame.fingerprint : "");
    const row = isValidFpr(fpr) && this.isFprAllowed(config, fpr) ? this.store.accountGetFull(fpr) : null;
    if (row) {
      sendJson(ws, {
        type: "key",
        fingerprint: fpr,
        public_key: row.publicKey,
        bundle: row.bundle,
      });
    } else {
      sendJson(ws, {
        type: "key",
        fingerprint: fpr,
        public_key: null,
        bundle: null,
      });
    }
  }

  private handleSetDiscoverable(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): void {
    const from = this.requireAuthedAllowed(ws, config);
    if (typeof frame.discoverable !== "boolean") {
      throw new RelayError("bad_frame", "discoverable 字段必须为布尔值", 400, { op: "set_discoverable" });
    }
    const updated = this.store.accountSetDiscoverable(from, frame.discoverable, now);
    if (!updated) {
      throw new RelayError("unknown_account", "账号不存在", 404, { op: "set_discoverable" });
    }
    sendJson(ws, { type: "visibility_ok", discoverable: frame.discoverable });
  }

  private async handleDirectoryList(
    ws: WebSocket,
    config: RelayConfig,
    frame: Record<string, unknown>,
    now: number,
  ): Promise<void> {
    let reqId: string | undefined;
    if (frame.req_id !== undefined) {
      if (typeof frame.req_id !== "string" || [...frame.req_id].length > 64) {
        this.requireAuthedAllowed(ws, config);
        throw new RelayError("bad_frame", "req_id 格式无效", 400, { op: "directory_list" });
      }
      reqId = frame.req_id;
    }
    const dirErrExtra = (): Record<string, unknown> => ({
      op: "directory_list",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
    });

    let from: string;
    try {
      from = this.requireAuthedAllowed(ws, config);
    } catch (err) {
      if (err instanceof RelayError) {
        throw new RelayError(err.code, err.message, err.httpStatus, { ...(err.extra ?? {}), ...dirErrExtra() });
      }
      throw err;
    }

    let query = "";
    if (frame.query !== undefined) {
      if (typeof frame.query !== "string" || [...frame.query].length > 128) {
        throw new RelayError("bad_frame", "query 格式无效", 400, dirErrExtra());
      }
      query = frame.query.trim().toLowerCase();
    }

    let limit = 50;
    if (frame.limit !== undefined) {
      if (typeof frame.limit !== "number" || !Number.isSafeInteger(frame.limit)) {
        throw new RelayError("bad_frame", "limit 必须为整数", 400, dirErrExtra());
      }
      limit = Math.min(100, Math.max(1, frame.limit));
    }

    let offset = 0;
    if (frame.offset !== undefined) {
      if (typeof frame.offset !== "number" || !Number.isSafeInteger(frame.offset)) {
        throw new RelayError("bad_frame", "offset 必须为整数", 400, dirErrExtra());
      }
      offset = Math.max(0, frame.offset);
    }

    if (!config.allowDirectory) {
      sendJson(ws, {
        type: "directory",
        ...(reqId !== undefined ? { req_id: reqId } : {}),
        enabled: false,
        members: [],
        total: 0,
        has_more: false,
      });
      return;
    }

    const liveSet = new Set<string>();
    for (const sock of this.ctx.getWebSockets()) {
      const att = this.getAttachment(sock);
      if (att.fpr && this.isFprAllowed(config, att.fpr)) {
        liveSet.add(att.fpr);
      }
    }

    const rows = this.store
      .accountListDiscoverable()
      .filter((row) => row.fingerprint !== from && this.isFprAllowed(config, row.fingerprint));

    const entries: Array<{
      fingerprint: string;
      display_name: string;
      has_bundle: boolean;
      online: boolean;
    }> = [];
    for (const row of rows) {
      const meta = await this.resolveActiveDirectoryMeta(row.fingerprint, row.publicKey, now);
      if (!meta) continue;
      const displayName = meta.name;
      if (query && !displayName.toLowerCase().includes(query) && !row.fingerprint.includes(query)) {
        continue;
      }
      entries.push({
        fingerprint: row.fingerprint,
        display_name: displayName,
        has_bundle: row.bundle !== null && row.bundle.trim().length > 0,
        online: liveSet.has(row.fingerprint),
      });
    }

    entries.sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1;
      const an = a.display_name.toLowerCase();
      const bn = b.display_name.toLowerCase();
      if (an < bn) return -1;
      if (an > bn) return 1;
      return a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0;
    });

    const total = entries.length;
    const page = entries.slice(offset, offset + limit);
    sendJson(ws, {
      type: "directory",
      ...(reqId !== undefined ? { req_id: reqId } : {}),
      enabled: true,
      members: page,
      total,
      has_more: offset + page.length < total,
    });
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    this.setAttachment(ws, { nonce: "", fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    this.setAttachment(ws, { nonce: "", fpr: null, deviceId: "", inFlight: [], lastFlushedId: 0 });
  }
}
