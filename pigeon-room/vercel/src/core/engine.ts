// AUTO-SYNCED from pigeon-room/core/src/engine.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// Serverless 单房间协议核心引擎（Cloudflare Workers DO 与 Vercel Functions 共用）
import {
  authPayload,
  authPayloadV2,
  constantTimeSecretEqual,
  derivePqAnchorPreview,
  extractDisplayNameFromPublicKey,
  openpgpVerifier,
  randomHex,
  sanitizePlainText,
  sha256Hex,
} from "./auth.js";
import {
  ABSOLUTE_MAX_MEMBERS,
  ABSOLUTE_SYNC_MAX_BYTES,
  MAX_PENDING_JOINS,
  PENDING_DECISION_TTL_MS,
  isValidFpr,
  normalizeFpr,
} from "./config.js";
import {
  RoomError,
  type AckResult,
  type AdminApproveResult,
  type AdminKickResult,
  type AdminPendingListResult,
  type AdminRejectResult,
  type AdminRoleResult,
  type AuthRequest,
  type FailedRecipient,
  type HealthPayload,
  type JoinCancelResult,
  type JoinOrAuthResult,
  type JoinRequest,
  type JoinStatusResult,
  type LeaveResult,
  type LiveDeliveryAdapter,
  type MemberRole,
  type ModerationPolicy,
  type PendingJoinResponse,
  type PendingJoinSummary,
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

export function isPendingJoinResponse(res: JoinOrAuthResult | PendingJoinResponse): res is PendingJoinResponse {
  return (res as PendingJoinResponse).status === "pending_approval";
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

  private isEnvOwner(fpr: string): boolean {
    return Boolean(this.config.adminFprs?.has(fpr));
  }

  private moderationPolicy(): ModerationPolicy {
    return {
      mode: this.config.mode,
      fixedOwners: this.config.adminFprs && this.config.adminFprs.size > 0 ? [...this.config.adminFprs] : null,
      allowedFprs: this.config.allowedFprs ? [...this.config.allowedFprs] : null,
    };
  }

  private effectiveRole(member: StoredMember): MemberRole {
    if (this.config.mode !== "group") return "member";
    if (this.config.adminFprs && this.config.adminFprs.size > 0) {
      if (this.isEnvOwner(member.fingerprint)) return "owner";
      return member.role === "admin" ? "admin" : "member";
    }
    return member.role ?? "member";
  }

  private isAdminRole(role: MemberRole): boolean {
    return role === "owner" || role === "admin";
  }

  async reconcileOwnersOnStart(): Promise<StoredMember[]> {
    return this.store.reconcileOwners(this.moderationPolicy());
  }

  private async ensureReconciledOwners(): Promise<StoredMember[]> {
    await this.listAllowedMembers();
    return this.store.reconcileOwners(this.moderationPolicy());
  }

  private async requireAdmin(actorFpr: string): Promise<{ member: StoredMember; role: MemberRole }> {
    this.assertAllowed(actorFpr);
    if (this.config.mode !== "group") {
      throw new RoomError("forbidden", "仅群聊模式支持管理员操作", 403);
    }
    const members = await this.ensureReconciledOwners();
    const member = members.find((m) => m.fingerprint === actorFpr);
    if (!member) {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    const role = this.effectiveRole(member);
    if (!this.isAdminRole(role)) {
      throw new RoomError("forbidden", "仅群主或管理员可执行此操作", 403);
    }
    return { member, role };
  }

  private async pendingCountForCaller(role: MemberRole, now: number): Promise<number | undefined> {
    if (this.config.mode !== "group" || !this.isAdminRole(role)) return undefined;
    const count = await this.store.pendingCount(now);
    if (!this.config.joinApproval && count === 0) return undefined;
    return count;
  }

  private async broadcastPendingCount(now: number): Promise<number> {
    const count = await this.store.pendingCount(now);
    this.live?.notifyPendingJoinsUpdated?.(count);
    return count;
  }

  async listAdminFprs(): Promise<Set<string>> {
    if (this.config.mode !== "group") return new Set();
    const members = await this.ensureReconciledOwners();
    const admins = new Set<string>();
    for (const m of members) {
      if (this.isAdminRole(this.effectiveRole(m))) {
        admins.add(m.fingerprint);
      }
    }
    return admins;
  }

  /** 公开健康探针：鉴权前绝不泄露成员列表、指纹、ADMIN_FPRS 或待审批人数；公布容量预算供客户端自动分块 */
  health(opts?: { roomScope?: string; storageReady?: boolean }): HealthPayload {
    const scope = this.normalizeScope(opts?.roomScope);
    return {
      ok: true,
      kind: "pigeon-room",
      protocol: 2,
      mode: this.config.mode,
      room_name: this.config.roomName,
      requires_secret: this.config.roomSecret !== null,
      ...(this.config.mode === "group" && this.config.joinApproval ? { join_approval: true } : {}),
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

  /** 清理已被移出 ALLOWED_FPRS 白名单的存量成员（连同会话、心跳、待收队列与实时 WS）；删除后重读最新成员表避免重复晋升 */
  private async listAllowedMembers(): Promise<StoredMember[]> {
    const all = await this.store.memberList();
    if (!this.config.allowedFprs) return all;
    let pruned = false;
    const fixedOwners = this.config.adminFprs && this.config.adminFprs.size > 0 ? [...this.config.adminFprs] : null;
    for (const m of all) {
      if (!this.isAllowed(m.fingerprint)) {
        pruned = true;
        await this.store.memberDelete(m.fingerprint, {
          promoteSuccessor: this.config.mode === "group" && fixedOwners === null,
          fixedOwners,
        });
        this.live?.disconnectMember?.(m.fingerprint, "not_allowed");
      }
    }
    return pruned ? this.store.memberList() : all;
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

  async buildSnapshot(now = this.now()): Promise<{ room: RoomSnapshot; online: string[]; pendingJoinCount?: number }> {
    const members = await this.ensureReconciledOwners();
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
        ...(this.config.mode === "group" ? { role: this.effectiveRole(m) } : {}),
      })),
    };
    let pendingJoinCount: number | undefined;
    if (this.config.mode === "group") {
      const cnt = await this.store.pendingCount(now);
      if (this.config.joinApproval || cnt > 0) {
        pendingJoinCount = cnt;
      }
    }
    return { room, online: onlineList, pendingJoinCount };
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
      const memberByteCeiling = Math.max(0, budget - baseSkeletonBytes);
      let usedMemberBytes = 0;
      for (let i = startCursor; i < membersTotal; i += 1) {
        const m = fullRoom.members[i];
        const mBytes = encoder.encode(JSON.stringify(m)).byteLength + (pageMembers.length > 0 ? 1 : 0);
        if (usedMemberBytes + mBytes > memberByteCeiling) {
          if (pageMembers.length === 0) {
            if (baseSkeletonBytes + mBytes <= budget) {
              pageMembers.push(m);
              usedMemberBytes += mBytes;
            } else {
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

    const measureTotal = (
      curMessages: WireMessage[],
      curHasMore: boolean,
      curOnline: string[],
      curOnlineOmitted: boolean,
    ) =>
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
    const msgBudget = Math.max(0, budget - envelopeBytes);
    const STORE_ESTIMATE_HEADROOM_BYTES = 1024;
    let messages: WireMessage[] = [];
    let hasMore = false;

    if (membersHasMore || msgBudget < 256) {
      hasMore = (await this.store.queueCount(fpr, now)) > 0;
    } else {
      const canTombstoneAtAbsoluteCeiling =
        omitMembers && roomPage.members.length === 0 && budget >= ABSOLUTE_SYNC_MAX_BYTES;
      const canRetryWithoutOnline = omitMembers && roomPage.members.length === 0 && effectiveOnline.length > 0;

      const peeked = await this.store.queuePeek(fpr, msgBudget, now, { tombstoneOversized: false });
      messages = [...peeked.messages];
      hasMore = peeked.hasMore;

      const singleExceededWithOnline =
        canRetryWithoutOnline &&
        ((messages.length === 0 && hasMore) ||
          (messages.length === 1 && measureTotal(messages, hasMore, effectiveOnline, false) > budget));
      if (singleExceededWithOnline) {
        effectiveOnline = [];
        onlineOmitted = true;
        const tightEnvelopeBytes = computeEnvelopeBytes(effectiveOnline, true);
        const tightProbeBudget = Math.max(0, budget - tightEnvelopeBytes + STORE_ESTIMATE_HEADROOM_BYTES);
        const retryPeeked = await this.store.queuePeek(fpr, tightProbeBudget, now, {
          tombstoneOversized: canTombstoneAtAbsoluteCeiling,
        });
        messages = [...retryPeeked.messages];
        hasMore = retryPeeked.hasMore;
      } else if (messages.length === 0 && hasMore) {
        const curEnvelopeBytes = computeEnvelopeBytes(effectiveOnline, onlineOmitted);
        const exactProbeBudget = Math.max(0, budget - curEnvelopeBytes + STORE_ESTIMATE_HEADROOM_BYTES);
        const probed = await this.store.queuePeek(fpr, exactProbeBudget, now, {
          tombstoneOversized: canTombstoneAtAbsoluteCeiling,
        });
        messages = [...probed.messages];
        hasMore = probed.hasMore;
      }

      while (messages.length > 0 && measureTotal(messages, hasMore, effectiveOnline, onlineOmitted) > budget) {
        if (messages.length > 1) {
          messages.pop();
          hasMore = true;
        } else if (!canTombstoneAtAbsoluteCeiling) {
          messages = [];
          hasMore = true;
          break;
        } else {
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

  /** 加入房间（首次加入、刷新公钥/PQ 密钥束，或启用群审批时原子进入待审批队列） */
  async join(
    req: JoinRequest,
    opts: { drainQueue?: boolean; peekQueue?: boolean; skipNonceCheck?: boolean; expectedScope?: string } = {},
  ): Promise<JoinOrAuthResult | PendingJoinResponse> {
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

    const displayName =
      sanitizePlainText(req.display_name, 64) ||
      (await extractDisplayNameFromPublicKey(parsed.normalizedKey)) ||
      `成员 ${parsed.fingerprint.slice(0, 8)}`;
    const note = sanitizePlainText(req.note, 120);
    const pendingToken = randomHex(32);
    const pendingTokenHash = await sha256Hex(pendingToken);

    const joined = await this.store.memberJoinOrPendingAtomic({
      member: {
        fingerprint: parsed.fingerprint,
        publicKey: parsed.normalizedKey,
        bundle,
        joinedAt: existing?.joinedAt ?? now,
        updatedAt: now,
      },
      mode: this.config.mode,
      maxMembers: this.config.maxMembers,
      joinApproval: this.config.mode === "group" && this.config.joinApproval,
      isEnvOwner: this.isEnvOwner(parsed.fingerprint),
      hasEnvAdmins: Boolean(this.config.adminFprs && this.config.adminFprs.size > 0),
      pendingMeta: {
        displayName,
        note,
        requestedAt: now,
        expiresAt: now + this.config.queueTtlSecs * 1000,
      },
      maxPending: MAX_PENDING_JOINS,
      pendingTokenHash,
      now,
    });

    if (joined.status === "room_full") {
      throw new RoomError(
        "room_full",
        this.config.mode === "dm" ? "私聊房间已满 2 人，已自动锁定" : "群聊成员数量已达上限",
        403,
      );
    }

    if (joined.status === "pending_full") {
      throw new RoomError("pending_full", "当前待审批入群申请已达上限，请稍后再试", 429);
    }

    if (joined.status === "pending") {
      await this.broadcastPendingCount(now);
      // 严禁在待审批响应中返回 members / online / messages / room / 成员 token
      return {
        status: "pending_approval",
        pending_token: pendingToken,
        fingerprint: parsed.fingerprint,
        room_name: this.config.roomName,
        requested_at: joined.pending.requestedAt,
        expires_at: joined.pending.expiresAt,
        note: joined.pending.note,
      };
    }

    await this.store.presenceTouch(parsed.fingerprint, now + this.config.presenceTtlSecs * 1000);
    const token = await this.issueSessionForMember(parsed.fingerprint, joined.member.gen, now);
    const queued = await this.store.queueCount(parsed.fingerprint, now);
    const { room: fullRoom, online, pendingJoinCount: broadcastPendingCount } = await this.buildSnapshot(now);
    const callerSnapshotRole = fullRoom.members.find((m) => m.fingerprint === parsed.fingerprint)?.role ?? this.effectiveRole(joined.member);
    const callerPendingCount = this.isAdminRole(callerSnapshotRole) ? broadcastPendingCount : undefined;
    const extraEnvelope: Record<string, unknown> = {
      token,
      fingerprint: parsed.fingerprint,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
    };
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
      extraEnvelope,
    });

    this.live?.broadcastRoomState?.(fullRoom, online, parsed.fingerprint, broadcastPendingCount);

    return {
      token,
      fingerprint: parsed.fingerprint,
      room: page.room,
      online: page.online,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
      ...(page.messages !== undefined ? { messages: page.messages, has_more: page.hasMore } : {}),
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (req.members_cursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /** 已加入成员凭私钥签名重新认证（绝不复活已退出或被踢成员） */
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
    let activeMember = existing;
    if (bundle && bundle !== existing.bundle) {
      const upd = await this.store.memberUpdateIfExists(fpr, { bundle, updatedAt: now }, existing.gen);
      if (upd.status === "not_found") {
        throw new RoomError("unknown_member", "成员已离开房间", 404);
      }
      if (upd.status === "conflict" || !upd.member) {
        throw new RoomError("conflict", "成员密钥正在并发更新，请重试", 409);
      }
      currentGen = upd.member.gen;
      activeMember = upd.member;
    }

    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const token = await this.issueSessionForMember(fpr, currentGen, now);
    const queued = await this.store.queueCount(fpr, now);
    const { room: fullRoom, online, pendingJoinCount: broadcastPendingCount } = await this.buildSnapshot(now);
    const callerSnapshotRole = fullRoom.members.find((m) => m.fingerprint === fpr)?.role ?? this.effectiveRole(activeMember);
    const callerPendingCount = this.isAdminRole(callerSnapshotRole) ? broadcastPendingCount : undefined;
    const extraEnvelope: Record<string, unknown> = {
      token,
      fingerprint: fpr,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
    };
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
      extraEnvelope,
    });

    this.live?.broadcastRoomState?.(fullRoom, online, fpr, broadcastPendingCount);

    return {
      token,
      fingerprint: fpr,
      room: page.room,
      online: page.online,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
      ...(page.messages !== undefined ? { messages: page.messages, has_more: page.hasMore } : {}),
      ...(page.membersOmitted ? { members_omitted: true } : {}),
      ...(page.onlineOmitted ? { online_omitted: true } : {}),
      ...(page.membersHasMore ? { members_has_more: true, members_next_cursor: page.membersNextCursor } : {}),
      ...(page.membersHasMore || (req.members_cursor ?? 0) > 0 || page.membersOmitted
        ? { members_total: page.membersTotal }
        : {}),
    };
  }

  /** 通过成员会话令牌鉴权（严格隔离 pending_token，绝不接受待审批令牌） */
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
      await this.store.memberDelete(fpr, {
        promoteSuccessor: this.config.mode === "group" && !this.config.adminFprs,
      });
      this.live?.disconnectMember?.(fpr, "not_allowed");
      throw new RoomError("not_allowed", "你的指纹不在该房间的白名单内", 403);
    }
    const member = await this.store.memberGet(fpr);
    if (!member) {
      throw new RoomError("bad_token", "成员已离开房间", 401);
    }
    return fpr;
  }

  private async authenticatePendingToken(pendingToken: string, now: number): Promise<string> {
    if (!pendingToken || typeof pendingToken !== "string") {
      throw new RoomError("bad_token", "缺少待审批令牌", 401);
    }
    const hash = await sha256Hex(pendingToken.trim());
    const fpr = await this.store.pendingTokenGetFpr(hash, now);
    if (!fpr) {
      throw new RoomError("bad_token", "待审批令牌无效或已过期", 401);
    }
    return fpr;
  }

  /** 申请人查询自身入群审批状态（严格隔离，绝不返回成员列表或消息） */
  async getJoinStatus(pendingToken: string): Promise<JoinStatusResult> {
    const now = this.now();
    const fpr = await this.authenticatePendingToken(pendingToken, now);
    const pending = await this.store.pendingGet(fpr, now);
    if (pending) {
      return {
        status: "pending",
        fingerprint: fpr,
        room_name: this.config.roomName,
        requested_at: pending.requestedAt,
        expires_at: pending.expiresAt,
      };
    }
    const decision = await this.store.pendingDecisionGet(fpr, now);
    if (decision) {
      if (decision.status === "approved") {
        if (!this.isAllowed(fpr) || !(await this.store.memberGet(fpr))) {
          return {
            status: "expired",
            fingerprint: fpr,
            room_name: this.config.roomName,
          };
        }
      }
      return {
        status: decision.status,
        fingerprint: fpr,
        room_name: this.config.roomName,
        decided_at: decision.decidedAt,
        ...(decision.reason ? { reason: decision.reason } : {}),
      };
    }
    const member = await this.store.memberGet(fpr);
    if (member) {
      return {
        status: "approved",
        fingerprint: fpr,
        room_name: this.config.roomName,
      };
    }
    return {
      status: "expired",
      fingerprint: fpr,
      room_name: this.config.roomName,
    };
  }

  /** 申请人主动撤回待审批申请（原子匹配待审批记录与令牌，保留已批准/已拒绝终态） */
  async cancelJoin(pendingToken: string): Promise<JoinCancelResult> {
    if (!pendingToken || typeof pendingToken !== "string") {
      throw new RoomError("bad_token", "缺少待审批令牌", 401);
    }
    const now = this.now();
    const tokenHash = await sha256Hex(pendingToken.trim());
    const res = await this.store.pendingCancelAtomic({ tokenHash, now });
    if (res.status === "already_approved") {
      throw new RoomError("already_approved", "入群申请已获批准，你已成为群成员；如需退出请使用退出房间", 409);
    }
    if (res.status === "already_rejected") {
      throw new RoomError("already_rejected", "入群申请已被管理员拒绝，无法撤回", 409);
    }
    if (res.status !== "cancelled") {
      if (res.status === "bad_token") {
        throw new RoomError("bad_token", "待审批令牌无效或已过期", 401);
      }
      throw new RoomError("pending_not_found", "未找到该待审批申请或已过期", 404);
    }
    await this.broadcastPendingCount(now);
    return { cancelled: true, fingerprint: res.fingerprint };
  }

  /** 管理员/群主拉取待审批列表（独立接口，绝不内联到 sync 字节预算） */
  async listPendingJoins(actorFpr: string): Promise<AdminPendingListResult> {
    const now = this.now();
    await this.requireAdmin(actorFpr);
    const records = await this.store.pendingList(now);
    const pending: PendingJoinSummary[] = await Promise.all(
      records.map(async (r) => ({
        fingerprint: r.fingerprint,
        display_name: r.displayName,
        pq_anchor: await derivePqAnchorPreview(r.bundle),
        note: r.note,
        requested_at: r.requestedAt,
        expires_at: r.expiresAt,
      })),
    );
    return { pending, total: pending.length };
  }

  private requireExpectedRequestedAt(opts?: { expectedRequestedAt?: number }): number {
    const rev = opts?.expectedRequestedAt;
    if (typeof rev !== "number" || !Number.isSafeInteger(rev) || rev <= 0) {
      throw new RoomError("pending_conflict", "缺少有效的申请版本（expected_requested_at），请刷新待审批列表后重试", 409);
    }
    return rev;
  }

  /** 管理员/群主审批通过入群申请（在存储事务/Lua 内原子重验调用方权限与申请版本） */
  async approveJoin(
    actorFpr: string,
    targetFprRaw: string,
    opts?: { expectedRequestedAt?: number },
  ): Promise<AdminApproveResult> {
    const now = this.now();
    await this.requireAdmin(actorFpr);
    const targetFpr = normalizeFpr(targetFprRaw ?? "");
    if (!isValidFpr(targetFpr)) {
      throw new RoomError("bad_fpr", "目标指纹格式错误", 400);
    }
    const expectedRequestedAt = this.requireExpectedRequestedAt(opts);
    const policy = this.moderationPolicy();
    if (!this.isAllowed(targetFpr)) {
      const rej = await this.store.pendingRejectAtomic({
        actorFpr,
        policy,
        targetFpr,
        expectedRequestedAt,
        reason: "指纹不在白名单内",
        now,
        decisionExpiresAt: now + PENDING_DECISION_TTL_MS,
      });
      if (rej.status === "not_member") throw new RoomError("not_member", "你不是该房间成员", 403);
      if (rej.status === "forbidden") throw new RoomError("forbidden", "仅群主或管理员可执行此操作", 403);
      if (rej.status === "conflict") throw new RoomError("pending_conflict", "申请记录已更新，请刷新后重试", 409);
      if (rej.status === "rejected") {
        await this.broadcastPendingCount(now);
        this.live?.notifyJoinDecision?.(targetFpr, "rejected", "指纹不在白名单内");
      }
      throw new RoomError("not_allowed", "该指纹不在房间白名单内", 403);
    }

    const res = await this.store.pendingApproveAtomic({
      actorFpr,
      policy,
      targetFpr,
      expectedRequestedAt,
      maxMembers: this.config.maxMembers,
      now,
      decisionExpiresAt: now + PENDING_DECISION_TTL_MS,
    });
    if (res.status === "not_member") {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    if (res.status === "forbidden") {
      throw new RoomError("forbidden", "仅群主或管理员可执行此操作", 403);
    }
    if (res.status === "not_found") {
      throw new RoomError("pending_not_found", "未找到该待审批申请或已过期", 404);
    }
    if (res.status === "conflict") {
      throw new RoomError("pending_conflict", "申请记录已更新，请刷新后重试", 409);
    }
    if (res.status === "room_full") {
      throw new RoomError("room_full", "群聊成员数量已达上限", 409);
    }

    const pendingCount = await this.broadcastPendingCount(now);
    const { room: fullRoom, online } = await this.buildSnapshot(now);
    this.live?.broadcastRoomState?.(fullRoom, online, undefined, pendingCount);
    this.live?.notifyJoinDecision?.(targetFpr, "approved");

    return {
      approved: true,
      fingerprint: targetFpr,
      pending_join_count: pendingCount,
      room_member_count: fullRoom.members.length,
    };
  }

  /** 管理员/群主拒绝入群申请（在存储事务/Lua 内原子重验调用方权限与申请版本） */
  async rejectJoin(
    actorFpr: string,
    targetFprRaw: string,
    reasonRaw?: string,
    opts?: { expectedRequestedAt?: number },
  ): Promise<AdminRejectResult> {
    const now = this.now();
    await this.requireAdmin(actorFpr);
    const targetFpr = normalizeFpr(targetFprRaw ?? "");
    if (!isValidFpr(targetFpr)) {
      throw new RoomError("bad_fpr", "目标指纹格式错误", 400);
    }
    const expectedRequestedAt = this.requireExpectedRequestedAt(opts);
    const reason = sanitizePlainText(reasonRaw, 120);
    const res = await this.store.pendingRejectAtomic({
      actorFpr,
      policy: this.moderationPolicy(),
      targetFpr,
      expectedRequestedAt,
      reason,
      now,
      decisionExpiresAt: now + PENDING_DECISION_TTL_MS,
    });
    if (res.status === "not_member") {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    if (res.status === "forbidden") {
      throw new RoomError("forbidden", "仅群主或管理员可执行此操作", 403);
    }
    if (res.status === "not_found") {
      throw new RoomError("pending_not_found", "未找到该待审批申请或已过期", 404);
    }
    if (res.status === "conflict") {
      throw new RoomError("pending_conflict", "申请记录已更新，请刷新后重试", 409);
    }
    const pendingCount = await this.broadcastPendingCount(now);
    this.live?.notifyJoinDecision?.(targetFpr, "rejected", reason || undefined);
    return { rejected: true, fingerprint: targetFpr, pending_join_count: pendingCount };
  }

  /** 管理员/群主移出成员（在存储事务/Lua 内原子重验操作者权限与目标约束） */
  async kickMember(actorFpr: string, targetFprRaw: string): Promise<AdminKickResult> {
    const now = this.now();
    await this.requireAdmin(actorFpr);
    const targetFpr = normalizeFpr(targetFprRaw ?? "");
    if (!isValidFpr(targetFpr)) {
      throw new RoomError("bad_fpr", "目标指纹格式错误", 400);
    }
    const res = await this.store.memberKickAtomic({
      actorFpr,
      policy: this.moderationPolicy(),
      targetFpr,
      now,
    });
    if (res.status === "cannot_kick_self") {
      throw new RoomError("cannot_kick_self", "不能移出自己，请使用退出房间", 400);
    }
    if (res.status === "not_member") {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    if (res.status === "unknown_member") {
      throw new RoomError("unknown_member", "目标成员不存在或已离开", 404);
    }
    if (res.status === "cannot_kick_env_owner") {
      throw new RoomError("cannot_kick_env_owner", "不能移出环境变量指定的固定群主", 403);
    }
    if (res.status === "forbidden") {
      throw new RoomError("forbidden", "无权移出该成员", 403);
    }
    this.live?.disconnectMember?.(targetFpr, "kicked");
    const { room: fullRoom, online, pendingJoinCount } = await this.buildSnapshot(now);
    this.live?.broadcastRoomState?.(fullRoom, online, undefined, pendingJoinCount);
    return { kicked: true, fingerprint: targetFpr };
  }

  /** 群主调整成员角色（在存储事务/Lua 内原子重验操作者权限与目标约束） */
  async setMemberRole(actorFpr: string, targetFprRaw: string, nextRoleRaw: string): Promise<AdminRoleResult> {
    const now = this.now();
    const { role: actorRole } = await this.requireAdmin(actorFpr);
    if (actorRole !== "owner") {
      throw new RoomError("forbidden", "仅群主可任命或取消管理员", 403);
    }
    const nextRole = nextRoleRaw === "admin" || nextRoleRaw === "member" ? nextRoleRaw : null;
    if (!nextRole) {
      throw new RoomError("bad_role", "角色仅支持 admin 或 member", 400);
    }
    const targetFpr = normalizeFpr(targetFprRaw ?? "");
    if (!isValidFpr(targetFpr)) {
      throw new RoomError("bad_fpr", "目标指纹格式错误", 400);
    }
    const upd = await this.store.memberSetRoleAtomic({
      actorFpr,
      policy: this.moderationPolicy(),
      targetFpr,
      nextRole,
    });
    if (upd.status === "cannot_change_self_role") {
      throw new RoomError("cannot_change_self_role", "不能更改自己的角色", 400);
    }
    if (upd.status === "not_member") {
      throw new RoomError("not_member", "你不是该房间成员", 403);
    }
    if (upd.status === "bad_role") {
      throw new RoomError("bad_role", "角色仅支持 admin 或 member", 400);
    }
    if (upd.status === "unknown_member" || upd.status === "not_found") {
      throw new RoomError("unknown_member", "目标成员不存在或已离开", 404);
    }
    if (upd.status === "cannot_demote_env_owner") {
      throw new RoomError("cannot_demote_env_owner", "不能变更环境变量指定的固定群主角色", 403);
    }
    if (upd.status === "forbidden") {
      throw new RoomError("forbidden", "无权变更该成员角色", 403);
    }
    const { room: fullRoom, online, pendingJoinCount } = await this.buildSnapshot(now);
    this.live?.broadcastRoomState?.(fullRoom, online, undefined, pendingJoinCount);
    if (nextRole === "admin" && pendingJoinCount !== undefined) {
      this.live?.notifyPendingJoinsUpdated?.(pendingJoinCount);
    }
    return { updated: true, fingerprint: targetFpr, role: nextRole };
  }

  /** WS 恢复会话 */
  async resume(
    token: string,
    opts: { drainQueue?: boolean; peekQueue?: boolean; membersCursor?: number; omitMembers?: boolean } = {},
  ): Promise<JoinOrAuthResult> {
    const now = this.now();
    const fpr = await this.authenticateToken(token);
    const existing = await this.store.memberGet(fpr);
    if (!existing) {
      throw new RoomError("bad_token", "成员已离开房间", 401);
    }
    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const queued = await this.store.queueCount(fpr, now);
    const { room: fullRoom, online, pendingJoinCount: broadcastPendingCount } = await this.buildSnapshot(now);
    const callerSnapshotRole = fullRoom.members.find((m) => m.fingerprint === fpr)?.role ?? this.effectiveRole(existing);
    const callerPendingCount = this.isAdminRole(callerSnapshotRole) ? broadcastPendingCount : undefined;
    const shouldPeek = opts.peekQueue ?? opts.drainQueue ?? false;
    const cleanToken = token.trim();
    const extraEnvelope: Record<string, unknown> = {
      token: cleanToken,
      fingerprint: fpr,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
    };
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: shouldPeek,
      omitMembers: opts.omitMembers === true,
      membersCursor: opts.membersCursor,
      extraEnvelope,
    });
    this.live?.broadcastRoomState?.(fullRoom, online, fpr, broadcastPendingCount);
    return {
      token: cleanToken,
      fingerprint: fpr,
      room: page.room,
      online: page.online,
      queued,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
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
    let activeMember = existing;
    if (typeof opts?.bundle === "string" && opts.bundle.trim().length > 0) {
      const next = opts.bundle.trim();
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
        if (upd.status === "updated" && upd.member) {
          bundleChanged = true;
          effectiveBundle = next;
          activeMember = upd.member;
        }
      }
    }

    await this.store.presenceTouch(fpr, now + this.config.presenceTtlSecs * 1000);
    const { room: fullRoom, online, pendingJoinCount: broadcastPendingCount } = await this.buildSnapshot(now);
    if (bundleChanged) {
      this.live?.broadcastRoomState?.(fullRoom, online, fpr, broadcastPendingCount);
    }
    const callerSnapshotRole = fullRoom.members.find((m) => m.fingerprint === fpr)?.role ?? this.effectiveRole(activeMember);
    const callerPendingCount = this.isAdminRole(callerSnapshotRole)
      ? await this.pendingCountForCaller(callerSnapshotRole, now)
      : undefined;

    const budget = Math.min(this.config.syncMaxBytes, Math.max(65536, opts?.maxBytes ?? this.config.syncMaxBytes));
    const bundleHash = effectiveBundle ? await sha256Hex(effectiveBundle) : null;
    const extraEnvelope: Record<string, unknown> = {
      bundle_hash: bundleHash,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
    };
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget,
      includeMessages: true,
      omitMembers: opts?.omitMembers === true,
      membersCursor: opts?.membersCursor,
      extraEnvelope,
    });

    return {
      room: page.room,
      online: page.online,
      messages: page.messages ?? [],
      has_more: page.hasMore ?? false,
      bundle_hash: bundleHash,
      ...(callerPendingCount !== undefined ? { pending_join_count: callerPendingCount } : {}),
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

  /** 主动退出房间（同时踢掉该指纹名下所有设备连接，动态群主模式下自动继任） */
  async leave(fpr: string): Promise<LeaveResult> {
    const now = this.now();
    await this.store.memberDelete(fpr, {
      promoteSuccessor: this.config.mode === "group" && !this.config.adminFprs,
    });
    this.live?.disconnectMember?.(fpr, "left");
    const { room: fullRoom, online, pendingJoinCount } = await this.buildSnapshot(now);
    this.live?.broadcastRoomState?.(fullRoom, online, fpr, pendingJoinCount);
    const page = await this.buildBudgetedPage({
      fpr,
      now,
      fullRoom,
      online,
      budget: this.config.syncMaxBytes,
      includeMessages: false,
      extraEnvelope: { left: true },
    });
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
