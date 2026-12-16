// AUTO-SYNCED from pigeon-room/core/src/engine.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// Serverless 单房间协议核心引擎（Cloudflare Workers DO 与 Vercel Functions 共用）
import { authPayload, authPayloadV2, constantTimeSecretEqual, openpgpVerifier, randomHex, sha256Hex } from "./auth.js";
import { ABSOLUTE_MAX_MEMBERS, ABSOLUTE_SYNC_MAX_BYTES, isValidFpr, normalizeFpr } from "./config.js";
import {
  RoomError,
  type AckResult,
  type AuthRequest,
  type FailedRecipient,
  type HealthPayload,
  type JoinOrAuthResult,
  type JoinRequest,
  type LeaveResult,
  type LiveDeliveryAdapter,
  type RoomConfig,
  type RoomSnapshot,
  type RoomStore,
  type RoomTransport,
  type SendRequest,
  type SendResult,
  type SignatureVerifier,
  type StoredMember,
  type SyncResult,
  type WireMessage,
} from "./types.js";

const encoder = new TextEncoder();

export interface RoomEngineOptions {
  config: RoomConfig;
  store: RoomStore;
  transports: RoomTransport[];
  verifier?: SignatureVerifier;
  live?: LiveDeliveryAdapter;
  now?: () => number;
  /** 可选默认房间作用域（如部署域名 origin 或 ROOM_ID），用于 v2 挑战绑定 */
  roomScope?: string;
}

export class RoomEngine {
  readonly config: RoomConfig;
  private readonly store: RoomStore;
  private readonly transports: RoomTransport[];
  private readonly verifier: SignatureVerifier;
  private readonly live?: LiveDeliveryAdapter;
  private readonly nowFn: () => number;
  private readonly defaultRoomScope?: string;

  constructor(opts: RoomEngineOptions) {
    this.config = opts.config;
    this.store = opts.store;
    this.transports = opts.transports;
    this.verifier = opts.verifier ?? openpgpVerifier;
    this.live = opts.live;
    this.nowFn = opts.now ?? (() => Date.now());
    this.defaultRoomScope = opts.roomScope ?? opts.config.roomId ?? undefined;
  }

  private now(): number {
    return this.nowFn();
  }

  private normalizeScope(scope?: string | null): string | null {
    const raw = (scope ?? this.defaultRoomScope ?? "").trim().replace(/\/+$/, "").toLowerCase();
    return raw.length > 0 ? raw : null;
  }

  /** 公开健康探针：鉴权前绝不泄露成员列表、指纹或人数；公布容量预算供客户端自动分块 */
  health(opts?: { roomScope?: string; storageReady?: boolean }): HealthPayload {
    const scope = this.normalizeScope(opts?.roomScope);
    return {
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: this.config.mode,
      room_name: this.config.roomName,
      requires_secret: this.config.roomSecret !== null,
      transport: [...this.transports],
      limits: {
        max_blocks: this.config.maxBlocks,
        max_block_bytes: this.config.maxBlockBytes,
        max_body_bytes: this.config.maxBodyBytes,
        sync_max_bytes: this.config.syncMaxBytes,
      },
      ...(scope ? { room_scope: scope } : {}),
      ...(opts?.storageReady !== undefined ? { storage_ready: opts.storageReady } : {}),
    };
  }

  /** 颁布一次性随机挑战 nonce */
  async issueChallenge(): Promise<{ nonce: string; expires_at: number }> {
    const nonce = randomHex(16);
    const expiresAt = this.now() + this.config.nonceTtlSecs * 1000;
    await this.store.noncePut(nonce, expiresAt);
    return { nonce, expires_at: expiresAt };
  }

  private isAllowed(fpr: string): boolean {
    return !this.config.allowedFprs || this.config.allowedFprs.has(fpr);
  }

  private assertAllowed(fpr: string): void {
    if (!this.isAllowed(fpr)) {
      this.live?.disconnectMember?.(fpr, "not_allowed");
      throw new RoomError("not_allowed", "你的指纹不在该房间的白名单内", 403);
    }
  }

  /** 清理已被移出 ALLOWED_FPRS 白名单的存量成员（连同会话、心跳、待收队列与实时 WS） */
  private async listAllowedMembers(): Promise<StoredMember[]> {
    const all = await this.store.memberList();
    if (!this.config.allowedFprs) return all;
    const allowed: StoredMember[] = [];
    for (const m of all) {
      if (this.isAllowed(m.fingerprint)) {
        allowed.push(m);
      } else {
        await this.store.memberDelete(m.fingerprint);
        this.live?.disconnectMember?.(m.fingerprint, "not_allowed");
      }
    }
    return allowed;
  }

  private async collectOnline(now: number, allowedFprSet: Set<string>): Promise<string[]> {
    const set = new Set<string>();
    for (const fpr of await this.store.presenceList(now)) {
      if (allowedFprSet.has(fpr)) set.add(fpr);
    }
    for (const fpr of this.live?.listLiveOnlineFprs?.() ?? []) {
      if (allowedFprSet.has(fpr)) {
        set.add(fpr);
      } else if (!this.isAllowed(fpr)) {
        this.live?.disconnectMember?.(fpr, "not_allowed");
      }
    }
    return [...set];
  }

  async buildSnapshot(now = this.now()): Promise<{ room: RoomSnapshot; online: string[] }> {
    const members = await this.listAllowedMembers();
    const allowedSet = new Set(members.map((m) => m.fingerprint));
    const onlineList = await this.collectOnline(now, allowedSet);
    const onlineSet = new Set(onlineList);
    const room: RoomSnapshot = {
      mode: this.config.mode,
      name: this.config.roomName,
      max_members: this.config.maxMembers,
      members: members.map((m) => ({
        fingerprint: m.fingerprint,
        public_key: m.publicKey,
        bundle: m.bundle,
        joined_at: m.joinedAt,
        online: onlineSet.has(m.fingerprint),
      })),
    };
    return { room, online: onlineList };
  }

  /**
   * NEW3-P0-01 & NEW4-P0-01 & P1-20: 始终按协议最大成员上限 ABSOLUTE_MAX_MEMBERS (256)
   * 预留满员 64-hex online 数组与信封开销，确保房间后续调大 MAX_MEMBERS（如 2→128→256）时，
   * 已入队消息仍可完整装入同步页而不会超出预算或误触发墓碑。
   */
  private maxAdmittedWireBytes(): number {
    const worstCaseEnvelopeReserve = ABSOLUTE_MAX_MEMBERS * 70 + 4096;
    return Math.max(4096, this.config.syncMaxBytes - worstCaseEnvelopeReserve);
  }

  /**
   * P1-20: 按严格 UTF-8 响应总字节预算（<= budget）裁剪成员页与消息页，
   * 杜绝 128 人 × 58KB 密钥束时响应突破 syncMaxBytes / Vercel 4.5MB 限制。
   */
  private async buildBudgetedPage(params: {
    fpr: string;
    now: number;
    fullRoom: RoomSnapshot;
    online: string[];
    budget: number;
    includeMessages: boolean;
    omitMembers?: boolean;
    membersCursor?: number;
    extraEnvelope: Record<string, unknown>;
  }): Promise<{
    room: RoomSnapshot;
    online: string[];
    onlineOmitted: boolean;
    membersOmitted: boolean;
    membersHasMore: boolean;
    membersNextCursor: number | null;
    membersTotal: number;
    messages?: WireMessage[];
    hasMore?: boolean;
  }> {
    const { fpr, now, fullRoom, online, budget, includeMessages, extraEnvelope } = params;
    const omitMembers = params.omitMembers === true;
    const membersTotal = fullRoom.members.length;
    const startCursor = Math.max(0, Math.min(membersTotal, Math.floor(params.membersCursor ?? 0)));

    const emptyRoom: RoomSnapshot = {
      mode: fullRoom.mode,
      name: fullRoom.name,
      max_members: fullRoom.max_members,
      members: [],
    };
    // 计算不含成员与消息项时的基础信封字节（预留分页元数据字段开销）
    const baseSkeletonBytes =
      encoder.encode(
        JSON.stringify({
          ...extraEnvelope,
          room: emptyRoom,
          online,
          ...(includeMessages ? { messages: [], has_more: true } : {}),
          members_omitted: true,
          members_has_more: true,
          members_next_cursor: membersTotal,
          members_total: membersTotal,
        }),
      ).byteLength + 128;

    const pageMembers: RoomSnapshot["members"] = [];
    let membersHasMore = false;
    let membersNextCursor: number | null = null;

    if (!omitMembers && startCursor < membersTotal) {
      // 保留至少 128B 余量，保证最终 JSON 字节不超 budget
      const memberByteCeiling = Math.max(0, budget - baseSkeletonBytes);
      let usedMemberBytes = 0;
      for (let i = startCursor; i < membersTotal; i += 1) {
        const m = fullRoom.members[i];
        const mBytes = encoder.encode(JSON.stringify(m)).byteLength + (pageMembers.length > 0 ? 1 : 0);
        if (usedMemberBytes + mBytes > memberByteCeiling) {
          if (pageMembers.length === 0) {
            // 若单条成员记录仍小于合理单条上限，至少推进 1 步避免游标死锁；否则仍需保证不突破预算
            if (baseSkeletonBytes + mBytes <= budget) {
              pageMembers.push(m);
              usedMemberBytes += mBytes;
            } else {
              // 极端情况：预算极小且单成员极大，退回至少返回 1 条以推进分页
              pageMembers.push(m);
              usedMemberBytes += mBytes;
            }
          }
          break;
        }
        pageMembers.push(m);
        usedMemberBytes += mBytes;
      }
      const nextIdx = startCursor + pageMembers.length;
      if (nextIdx < membersTotal) {
        membersHasMore = true;
        membersNextCursor = nextIdx;
      }
    }

    const roomPage: RoomSnapshot = {
      mode: fullRoom.mode,
      name: fullRoom.name,
      max_members: fullRoom.max_members,
      members: pageMembers,
    };

    const pageMeta: Record<string, unknown> = {
      ...(omitMembers ? { members_omitted: true } : {}),
      ...(membersHasMore ? { members_has_more: true, members_next_cursor: membersNextCursor } : {}),
      ...(membersHasMore || startCursor > 0 || omitMembers ? { members_total: membersTotal } : {}),
    };

    if (!includeMessages) {
      return {
        room: roomPage,
        online,
        onlineOmitted: false,
        membersOmitted: omitMembers,
        membersHasMore,
        membersNextCursor,
        membersTotal,
      };
    }

    let effectiveOnline = online;
    let onlineOmitted = false;

    const computeEnvelopeBytes = (curOnline: string[], curOnlineOmitted: boolean) =>
      encoder.encode(
        JSON.stringify({
          ...extraEnvelope,
          room: roomPage,
          online: curOnline,
          ...(curOnlineOmitted ? { online_omitted: true } : {}),
          messages: [],
          has_more: true,
          ...pageMeta,
        }),
      ).byteLength;

    const measureTotal = (curMessages: WireMessage[], curHasMore: boolean, curOnline: string[], curOnlineOmitted: boolean) =>
      encoder.encode(
        JSON.stringify({
          ...extraEnvelope,
          room: roomPage,
          online: curOnline,
          ...(curOnlineOmitted ? { online_omitted: true } : {}),
          messages: curMessages,
          has_more: curHasMore,
          ...pageMeta,
        }),
      ).byteLength;

    const envelopeBytes = computeEnvelopeBytes(effectiveOnline, onlineOmitted);
    // 预估阶段不额外扣减固定 slack，最终严格由下方 UTF-8 精确 measureTotal 校验 <= budget（NEW5-P0-02）
    const msgBudget = Math.max(0, budget - envelopeBytes);
    const STORE_ESTIMATE_HEADROOM_BYTES = 1024;
    let messages: WireMessage[] = [];
    let hasMore = false;

    if (membersHasMore || msgBudget < 256) {
      // 成员尚未翻完或剩余预算不足：本页不附带消息，先让客户端翻完成员列表后再以 omit_members 拉消息
      hasMore = (await this.store.queueCount(fpr, now)) > 0;
    } else {
      // NEW3-P0-01, NEW4-P0-01 & NEW5-P0-02:
      // 1) 仅当显式 omitMembers 且预算达到协议绝对上限 ABSOLUTE_SYNC_MAX_BYTES (1,500,000 B) 时，
      //    才允许对精确序列化后仍物理超限（> 1,500,000 B）的历史遗留超大消息返回墓碑；
      //    绝不凭底层存储的粗略字节估算直接触发不可逆墓碑与自动 ACK！
      // 2) 若运维临时调低 SYNC_MAX_BYTES（如 1.5MB → 64KB）或客户端传入较小 maxBytes，绝不墓碑化/删除存量合法消息！
      // 3) 当成员列表已省略但存量消息紧贴预算、仅被增长后的 online 数组挤超预算时，先临时省略 online 重试拉取以原样送达！
      const canTombstoneAtAbsoluteCeiling =
        omitMembers && roomPage.members.length === 0 && budget >= ABSOLUTE_SYNC_MAX_BYTES;
      const canRetryWithoutOnline = omitMembers && roomPage.members.length === 0 && effectiveOnline.length > 0;

      // 首轮始终禁用存储层估算墓碑
      const peeked = await this.store.queuePeek(fpr, msgBudget, now, { tombstoneOversized: false });
      messages = [...peeked.messages];
      hasMore = peeked.hasMore;

      // 若省略成员但带全量 online 时首条存量消息放不下（或精确复核超限），则清空本页 online（online_omitted=true）释放全部预算再取一次
      const singleExceededWithOnline =
        canRetryWithoutOnline &&
        ((messages.length === 0 && hasMore) ||
          (messages.length === 1 && measureTotal(messages, hasMore, effectiveOnline, false) > budget));
      if (singleExceededWithOnline) {
        effectiveOnline = [];
        onlineOmitted = true;
        const tightEnvelopeBytes = computeEnvelopeBytes(effectiveOnline, true);
        const tightMsgBudget = Math.max(0, budget - tightEnvelopeBytes);
        const retryPeeked = await this.store.queuePeek(fpr, tightMsgBudget, now, {
          tombstoneOversized: false,
        });
        messages = [...retryPeeked.messages];
        hasMore = retryPeeked.hasMore;
      }

      // NEW5-P0-02: 若常规 peek 因底层存储估算偏高（如 Redis #raw+#id+32 或 SQLite byte_size+128）返回空消息且队列非空，
      // 使用最小有界探查余量（+1024 B）拉取队首单条真实消息，并以精确 UTF-8 measureTotal 决定原样送达、暂留或墓碑化！
      if (messages.length === 0 && hasMore) {
        const curEnvelopeBytes = computeEnvelopeBytes(effectiveOnline, onlineOmitted);
        const exactProbeBudget = Math.max(0, budget - curEnvelopeBytes + STORE_ESTIMATE_HEADROOM_BYTES);
        const probed = await this.store.queuePeek(fpr, exactProbeBudget, now, { tombstoneOversized: false });
        if (probed.messages.length > 0) {
          const head = probed.messages[0];
          const headHasMore = probed.messages.length > 1 || probed.hasMore;
          const exactBytes = measureTotal([head], headHasMore, effectiveOnline, onlineOmitted);
          if (exactBytes <= budget) {
            messages = [head];
            hasMore = headHasMore;
          } else if (canTombstoneAtAbsoluteCeiling) {
            const rawSize = encoder.encode(JSON.stringify(head)).byteLength;
            messages = [
              {
                queue_id: head.queue_id,
                from: head.from,
                msg_id: head.msg_id,
                blocks: [],
                created_at: head.created_at,
                oversized: true,
                byte_size: rawSize,
              },
            ];
            hasMore = headHasMore;
          } else {
            messages = [];
            hasMore = true;
          }
        } else if (canTombstoneAtAbsoluteCeiling) {
          // 队首单条远超 1,500,000 B（连 +1024 B 探查都装不下），由存储直接返回轻量墓碑避免将超大正文载入 DO 内存
          const tightMsgBudget = Math.max(0, budget - curEnvelopeBytes);
          const tombPeeked = await this.store.queuePeek(fpr, tightMsgBudget, now, { tombstoneOversized: true });
          messages = [...tombPeeked.messages];
          hasMore = tombPeeked.hasMore;
        }
      }

      // 最终精确 UTF-8 序列化字节复核：确保整体 JSON 响应严格 <= budget（绝不因首条例外突破 syncMaxBytes，P1-20）
      while (messages.length > 0 && measureTotal(messages, hasMore, effectiveOnline, onlineOmitted) > budget) {
        if (messages.length > 1) {
          messages.pop();
          hasMore = true;
        } else if (!canTombstoneAtAbsoluteCeiling) {
          // 带成员快照、调用方缩小 maxBytes 或服务端调低 SYNC_MAX_BYTES < 1,500,000：
          // 本页退回空消息并保留队列，绝不误标墓碑导致客户端自动 ACK 删信！
          messages = [];
          hasMore = true;
          break;
        } else {
          // P1-20: 仅成员与 online 均已省略且预算达到 1,500,000 B 绝对硬上限仍装不下的历史超大消息，下发紧凑墓碑（~180 B）
          const oversizedMsg = messages[0];
          const rawSize = encoder.encode(JSON.stringify(oversizedMsg)).byteLength;
          messages = [
            {
              queue_id: oversizedMsg.queue_id,
              from: oversizedMsg.from,
              msg_id: oversizedMsg.msg_id,
              blocks: [],
              created_at: oversizedMsg.created_at,
              oversized: true,
              byte_size: rawSize,
            },
          ];
          break;
        }
      }
    }

    return {
      room: roomPage,
      online: effectiveOnline,
      onlineOmitted,
      membersOmitted: omitMembers,
      membersHasMore,
      membersNextCursor,
      membersTotal,
      messages,
      hasMore,
    };
  }

  private async issueSessionForMember(fpr: string, expectedGen: number, now: number): Promise<string> {
    const token = randomHex(32);
    const hash = await sha256Hex(token);
    const ok = await this.store.sessionPutIfMember(hash, fpr, expectedGen, now);
    if (!ok) {
      throw new RoomError("not_member", "成员状态已变更或已离开房间，请重试", 409);
    }
    return token;
  }

  private async buildChallengePayload(
    kind: "pigeon-room-join" | "pigeon-room-auth",
    fpr: string,
    nonce: string,
    bundle: string | null,
    authV?: 1 | 2,
    reqScope?: string,
    expectedScope?: string,
  ): Promise<Uint8Array> {
    if (authV === 2) {
      const serverScope = this.normalizeScope(expectedScope);
      const clientScope = this.normalizeScope(reqScope);
      if (!clientScope) {
        throw new RoomError("bad_scope", "v2 认证缺少房间作用域绑定", 400);
      }
      if (serverScope && clientScope !== serverScope) {
        throw new RoomError("bad_scope", "挑战签名绑定的房间作用域不匹配", 401);
      }
      const bundleHash = bundle ? await sha256Hex(bundle) : null;
      return authPayloadV2({ kind, scope: clientScope, fpr, nonce, bundleHash });
    }
    return authPayload(kind, fpr, nonce);
  }

  /** 加入房间（首次加入或刷新公钥/PQ 密钥束） */
  async join(
    req: JoinRequest,
    opts: { drainQueue?: boolean; peekQueue?: boolean; skipNonceCheck?: boolean; expectedScope?: string } = {},
  ): Promise<JoinOrAuthResult> {
    const now = this.now();
    if (!req.public_key || typeof req.public_key !== "string") {
      throw new RoomError("bad_key", "缺少公钥");
    }
    if (!req.sig_b64 || typeof req.sig_b64 !== "string") {
      throw new RoomError("bad_sig", "缺少挑战签名");
    }
    if (!req.nonce || typeof req.nonce !== "string") {
      throw new RoomError("bad_nonce", "缺少挑战随机数");
    }

    let parsed: { fingerprint: string; normalizedKey: string };
    try {
      parsed = await this.verifier.parsePublicKey(req.public_key);
    } catch (e) {
      throw new RoomError("bad_key", `无法解析公钥: ${String(e)}`);
    }

    const claimedFpr = normalizeFpr(req.fingerprint ?? "");
    if (claimedFpr !== parsed.fingerprint) {
      throw new RoomError("fpr_mismatch", "指纹与公钥不符");
    }

    this.assertAllowed(parsed.fingerprint);
    // 先清理移出白名单的旧成员，避免其占满 DM 2 人名额
    if (this.config.allowedFprs) {
      await this.listAllowedMembers();
    }

    const existing = await this.store.memberGet(parsed.fingerprint);
    // P1-22: 凡配置了 ROOM_SECRET，/join 一律校验口令（既有成员无口令重连请走签名 /auth）
    if (this.config.roomSecret !== null) {
      const provided = typeof req.secret === "string" ? req.secret : "";
      if (!provided || !(await constantTimeSecretEqual(provided, this.config.roomSecret))) {
        throw new RoomError("bad_secret", "房间口令错误", 403);
      }
    }

    const bundle = typeof req.bundle === "string" && req.bundle.trim().length > 0 ? req.bundle.trim() : null;
    if (bundle && encoder.encode(bundle).byteLength > 65536) {
      throw new RoomError("bad_bundle", "密钥束体积超出限制");
    }

    if (!opts.skipNonceCheck) {
      const nonceOk = await this.store.nonceConsume(req.nonce, now);
      if (!nonceOk) {
        throw new RoomError("bad_nonce", "挑战已失效或已使用，请重试", 401);
      }
    }

    const payload = await this.buildChallengePayload(
      "pigeon-room-join",
      parsed.fingerprint,
      req.nonce,
      bundle,
      req.auth_v,
      req.room_scope,
      opts.expectedScope,
    );
    const sigOk = await this.verifier.verifyDetached(parsed.normalizedKey, req.sig_b64, payload);
    if (!sigOk) {
      throw new RoomError("bad_sig", "OpenPGP 分离签名验证失败", 401);
    }

    const joined = await this.store.memberJoinAtomic(
      {
        fingerprint: parsed.fingerprint,
        publicKey: parsed.normalizedKey,
        bundle,
        joinedAt: existing?.joinedAt ?? now,
        updatedAt: now,
      },
      this.config.maxMembers,
    );

    if (joined.status === "room_full" || !joined.member) {
      throw new RoomError(
        "room_full",
        this.config.mode === "dm" ? "私聊房间已满 2 人，已自动锁定" : "群聊成员数量已达上限",
        403,
      );
    }

    await this.store.presenceTouch(parsed.fingerprint, now + this.config.presenceTtlSecs * 1000);
    const token = await this.issueSessionForMember(parsed.fingerprint, joined.member.gen, now);
    const queued = await this.store.queueCount(parsed.fingerprint, now);
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    const shouldPeek = opts.peekQueue ?? opts.drainQueue ?? false;
    const page = await this.buildBudgetedPage({
      fpr: parsed.fingerprint,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: shouldPeek,
      omitMembers: req.omit_members === true,
      membersCursor: req.members_cursor,
      extraEnvelope: { token, fingerprint: parsed.fingerprint, queued },
    });

    this.live?.broadcastRoomState?.(fullRoom, online, parsed.fingerprint);

    return {
      token,
      fingerprint: parsed.fingerprint,
      room: page.room,
      online: page.online,
      queued,
      ...(page.messages !== undefined ? { messages: page.messages, has_more: page.hasMore } : {}),
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (req.members_cursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /** 已加入成员凭私钥签名重新认证（绝不复活已退出成员） */
  async auth(
    req: AuthRequest,
    opts: { drainQueue?: boolean; peekQueue?: boolean; skipNonceCheck?: boolean; expectedScope?: string } = {},
  ): Promise<JoinOrAuthResult> {
    const now = this.now();
    const fpr = normalizeFpr(req.fingerprint ?? "");
    if (!isValidFpr(fpr)) {
      throw new RoomError("bad_fpr", "指纹格式错误");
    }
    this.assertAllowed(fpr);

    const existing = await this.store.memberGet(fpr);
    if (!existing) {
      throw new RoomError("unknown_member", "该指纹尚未加入此房间", 404);
    }

    const bundle = typeof req.bundle === "string" && req.bundle.trim().length > 0 ? req.bundle.trim() : null;
    if (bundle && encoder.encode(bundle).byteLength > 65536) {
      throw new RoomError("bad_bundle", "密钥束体积超出限制");
    }

    if (!opts.skipNonceCheck) {
      const nonceOk = await this.store.nonceConsume(req.nonce ?? "", now);
      if (!nonceOk) {
        throw new RoomError("bad_nonce", "挑战已失效或已使用，请重试", 401);
      }
    }

    const payload = await this.buildChallengePayload(
      "pigeon-room-auth",
      fpr,
      req.nonce,
      bundle,
      req.auth_v,
      req.room_scope,
      opts.expectedScope,
    );
    const sigOk = await this.verifier.verifyDetached(existing.publicKey, req.sig_b64 ?? "", payload);
    if (!sigOk) {
      throw new RoomError("bad_sig", "OpenPGP 分离签名验证失败", 401);
    }

    let currentGen = existing.gen;
    if (bundle && bundle !== existing.bundle) {
      const upd = await this.store.memberUpdateIfExists(fpr, { bundle, updatedAt: now }, existing.gen);
      if (upd.status === "not_found") {
        throw new RoomError("unknown_member", "成员已离开房间", 404);
      }
      if (upd.status === "conflict" || !upd.member) {
        throw new RoomError("conflict", "成员密钥正在并发更新，请重试", 409);
      }
      currentGen = upd.member.gen;
    }

    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const token = await this.issueSessionForMember(fpr, currentGen, now);
    const queued = await this.store.queueCount(fpr, now);
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    const shouldPeek = opts.peekQueue ?? opts.drainQueue ?? false;
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: shouldPeek,
      omitMembers: req.omit_members === true,
      membersCursor: req.members_cursor,
      extraEnvelope: { token, fingerprint: fpr, queued },
    });

    this.live?.broadcastRoomState?.(fullRoom, online, fpr);

    return {
      token,
      fingerprint: fpr,
      room: page.room,
      online: page.online,
      queued,
      ...(page.messages !== undefined ? { messages: page.messages, has_more: page.hasMore } : {}),
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (req.members_cursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /** 通过会话令牌鉴权（HTTP Bearer 与 WS resume 共用） */
  async authenticateToken(token: string): Promise<string> {
    if (!token || typeof token !== "string") {
      throw new RoomError("bad_token", "缺少会话令牌", 401);
    }
    const hash = await sha256Hex(token.trim());
    const fpr = await this.store.sessionGetFpr(hash);
    if (!fpr) {
      throw new RoomError("bad_token", "会话已失效，请重新认证", 401);
    }
    if (!this.isAllowed(fpr)) {
      await this.store.memberDelete(fpr);
      this.live?.disconnectMember?.(fpr, "not_allowed");
      throw new RoomError("not_allowed", "你的指纹不在该房间的白名单内", 403);
    }
    const member = await this.store.memberGet(fpr);
    if (!member) {
      throw new RoomError("bad_token", "成员已离开房间", 401);
    }
    return fpr;
  }

  /** WS 恢复会话 */
  async resume(
    token: string,
    opts: { drainQueue?: boolean; peekQueue?: boolean; membersCursor?: number; omitMembers?: boolean } = {},
  ): Promise<JoinOrAuthResult> {
    const now = this.now();
    const fpr = await this.authenticateToken(token);
    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const queued = await this.store.queueCount(fpr, now);
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    const shouldPeek = opts.peekQueue ?? opts.drainQueue ?? false;
    const cleanToken = token.trim();
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: shouldPeek,
      omitMembers: opts.omitMembers === true,
      membersCursor: opts.membersCursor,
      extraEnvelope: { token: cleanToken, fingerprint: fpr, queued },
    });
    this.live?.broadcastRoomState?.(fullRoom, online, fpr);
    return {
      token: cleanToken,
      fingerprint: fpr,
      room: page.room,
      online: page.online,
      queued,
      ...(page.messages !== undefined ? { messages: page.messages, has_more: page.hasMore } : {}),
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (opts.membersCursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /**
   * 向房间内其他允许成员投递密文块：
   * - 先持久化入待确认队列（保证 WS 断线或客户端未落库时不丢信），同 (to, from, msg_id) 幂等去重
   * - 再尝试实时 WS 直推（携带 queue_id，客户端落库后 ACK 删除）
   * - 单个收件人队列满不中断其余收件人投递，如实返回 failed_recipients
   */
  async send(fromFpr: string, req: SendRequest): Promise<SendResult> {
    const now = this.now();
    this.assertAllowed(fromFpr);
    const sender = await this.store.memberGet(fromFpr);
    if (!sender) {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    if (!req.msg_id || typeof req.msg_id !== "string" || req.msg_id.length > 64) {
      throw new RoomError("bad_msg_id", "消息 ID 无效");
    }
    if (!Array.isArray(req.blocks) || req.blocks.length === 0 || req.blocks.length > this.config.maxBlocks) {
      throw new RoomError("bad_blocks", `密文块数量须在 1–${this.config.maxBlocks} 之间`);
    }
    for (const block of req.blocks) {
      if (typeof block !== "string" || encoder.encode(block).byteLength > this.config.maxBlockBytes) {
        throw new RoomError("bad_blocks", `单个密文块不得超过 ${this.config.maxBlockBytes} 字节`);
      }
    }

    // P1-20 & NEW3-P0-01: 按最终 HTTP/WS 完整封装测量单条消息 UTF-8 字节长度，
    // 预留满员 online 列表与响应信封预算，入队前直接拒绝任何超出单页安全容量的消息
    const maxSingleWireBytes = this.maxAdmittedWireBytes();
    const probeWireBytes = encoder.encode(
      JSON.stringify({
        type: "message",
        queue_id: "999999999999",
        from: fromFpr,
        msg_id: req.msg_id,
        blocks: req.blocks,
        created_at: now,
      }),
    ).byteLength;
    if (probeWireBytes > maxSingleWireBytes) {
      throw new RoomError(
        "payload_too_large",
        `单条消息封装后体积（${probeWireBytes} 字节）超出同步上限（${maxSingleWireBytes} 字节），请拆分后发送`,
        413,
      );
    }

    await this.store.presenceTouch(fromFpr, now + this.config.presenceTtlSecs * 1000);

    const members = await this.listAllowedMembers();
    const recipients = members.filter((m) => m.fingerprint !== fromFpr).map((m) => m.fingerprint);

    let delivered = 0;
    let queued = 0;
    const failedRecipients: FailedRecipient[] = [];

    for (const toFpr of recipients) {
      const pushed = await this.store.queuePush(
        {
          toFpr,
          fromFpr,
          msgId: req.msg_id,
          blocks: req.blocks,
          createdAt: now,
          expiresAt: now + this.config.queueTtlSecs * 1000,
        },
        this.config.queueMax,
        now,
        this.config.maxQueueBytesPerRecipient,
      );
      if (!pushed.ok || !pushed.id) {
        failedRecipients.push({ fpr: toFpr, code: "queue_full" });
        continue;
      }

      const wire: WireMessage = {
        queue_id: pushed.id,
        from: fromFpr,
        msg_id: req.msg_id,
        blocks: req.blocks,
        created_at: now,
      };
      const pushedLive = this.live?.deliverMessage(toFpr, wire) ?? false;
      if (pushedLive) {
        delivered += 1;
      } else {
        queued += 1;
      }
    }

    if (recipients.length > 0 && delivered === 0 && queued === 0 && failedRecipients.length > 0) {
      throw new RoomError("queue_full", "对方离线消息队列已满", 429);
    }

    return {
      msg_id: req.msg_id,
      delivered,
      queued,
      recipients,
      ...(failedRecipients.length > 0 ? { failed_recipients: failedRecipients } : {}),
    };
  }

  /** 分页读取待确认消息（不删除） + 刷新在线心跳 + 仅更新既有成员密钥束 + 返回分页成员快照（P1-19, P1-20） */
  async sync(
    fpr: string,
    opts?: { bundle?: string | null; maxBytes?: number; omitMembers?: boolean; membersCursor?: number },
  ): Promise<SyncResult> {
    const now = this.now();
    this.assertAllowed(fpr);
    const existing = await this.store.memberGet(fpr);
    if (!existing) {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }

    let bundleChanged = false;
    let effectiveBundle = existing.bundle;
    if (typeof opts?.bundle === "string" && opts.bundle.trim().length > 0) {
      const next = opts.bundle.trim();
      // P1-19: 拒绝超大密钥束并显式报错，绝不静默跳过导致吊销/轮换未生效
      if (encoder.encode(next).byteLength > 65536) {
        throw new RoomError("bundle_too_large", "密钥束体积超过 65,536 字节上限，请精简历史证书或吊销列表后重试", 413);
      }
      if (next !== existing.bundle) {
        const upd = await this.store.memberUpdateIfExists(fpr, { bundle: next, updatedAt: now }, existing.gen);
        if (upd.status === "not_found") {
          throw new RoomError("not_member", "成员已离开房间", 403);
        }
        if (upd.status === "conflict") {
          throw new RoomError("conflict", "成员密钥束正在并发更新，请重试", 409);
        }
        if (upd.status === "updated") {
          bundleChanged = true;
          effectiveBundle = next;
        }
      }
    }

    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    if (bundleChanged) {
      this.live?.broadcastRoomState?.(fullRoom, online, fpr);
    }

    const budget = Math.min(this.config.syncMaxBytes, Math.max(65536, opts?.maxBytes ?? this.config.syncMaxBytes));
    const bundleHash = effectiveBundle ? await sha256Hex(effectiveBundle) : null;
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget,
      includeMessages: true,
      omitMembers: opts?.omitMembers === true,
      membersCursor: opts?.membersCursor,
      extraEnvelope: { bundle_hash: bundleHash },
    });

    return {
      room: page.room,
      online: page.online,
      messages: page.messages ?? [],
      has_more: page.hasMore ?? false,
      bundle_hash: bundleHash,
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (opts?.membersCursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /** 客户端本地持久化成功后显式幂等确认删除待收消息 */
  async ack(fpr: string, queueIds: string[]): Promise<AckResult> {
    const now = this.now();
    this.assertAllowed(fpr);
    const existing = await this.store.memberGet(fpr);
    if (!existing) {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    const clean = Array.isArray(queueIds)
      ? [...new Set(queueIds.filter((id): id is string => typeof id === "string" && id.trim().length > 0))]
      : [];
    const acked = await this.store.queueAck(fpr, clean);
    const remaining = await this.store.queueCount(fpr, now);
    return { acked, remaining };
  }

  /** 主动退出房间（同时踢掉该指纹名下所有设备连接） */
  async leave(fpr: string): Promise<LeaveResult> {
    const now = this.now();
    await this.store.memberDelete(fpr);
    this.live?.disconnectMember?.(fpr, "left");
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    this.live?.broadcastRoomState?.(fullRoom, online, fpr);
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: false,
      extraEnvelope: { left: true },
    });
    // P1-20: 若剩余成员快照超过单页预算，退出者无需残缺目录，明确省略成员并给出总数
    if (page.membersHasMore) {
      return {
        left: true,
        room: {
          mode: fullRoom.mode,
          name: fullRoom.name,
          max_members: fullRoom.max_members,
          members: [],
        },
        members_omitted: true,
        members_total: fullRoom.members.length,
      };
    }
    return { left: true, room: page.room };
  }

  /** 清理过期数据 */
  async purgeExpired(): Promise<void> {
    await this.store.purgeExpired(this.now());
  }
}
