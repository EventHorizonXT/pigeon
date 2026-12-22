// 单个 Serverless 房间端点客户端：自动探测并适配 WebSocket（Cloudflare Workers）与 HTTP 同步（Vercel）
// 支持 v2 作用域挑战签名、auth 优先重连、WS 握手/心跳超时与连续失败自动降级 HTTP、
// 连接代次隔离 + AbortController 取消、顺序状态/消息交付、分页同步、显式 ACK 与确认式离房。
import { signDetachedB64 } from "./pgp";
import { toHex } from "./bundle";
import { sha256 } from "./pq";
import { normalizeRoomHttpUrl, toRoomWsUrl } from "./roomInvite";
import type { RelayIdentitySource, WebSocketLike } from "./relay";
import type {
  PendingJoinSummary,
  RoomHealthInfo,
  RoomLimitsInfo,
  RoomMemberInfo,
  RoomMemberRole,
  RoomMode,
  RoomStatus,
  RoomTransport,
} from "./types";

export interface RoomPendingApprovalEvent {
  status: "pending_approval";
  pendingToken: string;
  fingerprint: string;
  roomName: string;
  requestedAt: number;
  expiresAt: number;
  note: string;
}

export interface RoomJoinStatusInfo {
  status: "pending" | "approved" | "rejected" | "expired";
  fingerprint: string;
  roomName: string;
  requestedAt?: number;
  expiresAt?: number;
  decidedAt?: number;
  reason?: string;
}

export interface RoomStateEvent {
  mode: RoomMode;
  roomName: string;
  maxMembers: number;
  members: RoomMemberInfo[];
  online: string[];
  pendingJoinCount?: number;
}

export interface RoomSendFailureRecipient {
  fpr: string;
  code: string;
}

export interface RoomClientHandlers {
  onStatus?: (
    status: RoomStatus,
    info?: {
      transport?: RoomTransport;
      error?: string | null;
      roomName?: string;
      mode?: RoomMode;
      limits?: RoomLimitsInfo;
      roomScope?: string | null;
    },
  ) => void;
  onRoomState?: (state: RoomStateEvent) => void | Promise<void>;
  onPendingApproval?: (info: RoomPendingApprovalEvent) => void;
  onPendingJoinsUpdated?: (count: number) => void;
  onJoinDecision?: (status: "approved" | "rejected", reason?: string) => void;
  onMessage?: (
    from: string,
    msgId: string,
    blocks: string[],
    createdAt: number,
    queueId?: string,
  ) => void | Promise<void>;
  onSentAck?: (
    msgId: string,
    delivered: number,
    queued: number,
    failedRecipients?: RoomSendFailureRecipient[],
  ) => void;
  onSendError?: (msgId: string, code: string, message: string) => void;
  onError?: (code: string, message: string, fatal: boolean) => void;
}

export interface RoomClientOptions {
  url: string;
  secret?: string;
  preferredTransport?: RoomTransport;
  identity: RelayIdentitySource;
  handlers: RoomClientHandlers;
  getToken: () => string | null;
  setToken: (token: string) => void;
  fetchImpl?: typeof fetch;
  socketFactory?: (url: string) => WebSocketLike;
  /** P1-06: 仅测试/显式开关允许非回环明文 http/ws，绝不因注入自定义 fetch/socket 隐式放行 */
  allowInsecure?: boolean;
  /** P1-17: 锁定该端点预期房间模式（dm/group），服务端模式不符时立即 fail-closed */
  expectedMode?: RoomMode;
  /** 可选：群聊入群验证附言 */
  joinNote?: string;
  /** 可选：群聊是否已知启用管理员审批 */
  joinApproval?: boolean;
  /** 可选：优先走签名 /auth（审批通过后免口令换取正式会话令牌） */
  preferAuth?: boolean;
  pollIntervalMs?: number;
  backgroundPollIntervalMs?: number;
  requestTimeoutMs?: number;
  wsHandshakeTimeoutMs?: number;
  wsPongTimeoutMs?: number;
}

interface RawMember {
  fingerprint: string;
  public_key: string;
  bundle?: string | null;
  joined_at?: number;
  online?: boolean;
  role?: RoomMemberRole;
}

interface RawRoom {
  mode: RoomMode;
  name: string;
  max_members?: number;
  members: RawMember[];
}

interface RawWireMessage {
  queue_id?: string;
  from: string;
  msg_id: string;
  blocks: string[];
  created_at: number;
  oversized?: boolean;
  byte_size?: number;
}

function mapRoomState(rawRoom: RawRoom, online: string[], pendingJoinCount?: number): RoomStateEvent {
  // P1-17: 严格校验 mode 字段，绝不把非法或未知模式静默降级为 group
  if (rawRoom.mode !== "dm" && rawRoom.mode !== "group") {
    throw Object.assign(new Error(`房间快照包含无效的模式字段: ${String((rawRoom as { mode?: unknown }).mode)}`), {
      code: "invalid_response",
    });
  }
  const onlineSet = new Set(online);
  return {
    mode: rawRoom.mode,
    roomName: rawRoom.name ?? "",
    maxMembers: rawRoom.max_members ?? (rawRoom.mode === "dm" ? 2 : 128),
    members: (rawRoom.members ?? []).map((m) => ({
      fingerprint: m.fingerprint,
      publicKey: m.public_key,
      bundle: m.bundle ?? null,
      joinedAt: m.joined_at ?? Date.now(),
      online: m.online ?? onlineSet.has(m.fingerprint),
      ...(m.role === "owner" || m.role === "admin" || m.role === "member" ? { role: m.role } : {}),
    })),
    online,
    ...(typeof pendingJoinCount === "number" ? { pendingJoinCount } : {}),
  };
}

function mergeRoomMembers(acc: RoomMemberInfo[], incoming: RoomMemberInfo[]): RoomMemberInfo[] {
  const byFpr = new Map<string, RoomMemberInfo>();
  for (const m of acc) byFpr.set(m.fingerprint, m);
  for (const m of incoming) byFpr.set(m.fingerprint, m);
  return [...byFpr.values()];
}

function parseLimits(raw: unknown): RoomLimitsInfo | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const r = raw as Record<string, unknown>;
  const maxBlocks = Number(r.max_blocks);
  const maxBlockBytes = Number(r.max_block_bytes);
  const maxBodyBytes = Number(r.max_body_bytes);
  const syncMaxBytes = Number(r.sync_max_bytes);
  if (!Number.isFinite(maxBlocks) || !Number.isFinite(maxBlockBytes)) return undefined;
  return {
    maxBlocks: Math.max(1, maxBlocks),
    maxBlockBytes: Math.max(256, maxBlockBytes),
    maxBodyBytes: Number.isFinite(maxBodyBytes) ? Math.max(65536, maxBodyBytes) : 2 * 1024 * 1024,
    syncMaxBytes: Number.isFinite(syncMaxBytes) ? Math.max(65536, syncMaxBytes) : 1_500_000,
  };
}

function parseJsonResponseStrict(res: Response, text: string): Record<string, unknown> {
  const ct = (res.headers.get("content-type") ?? "").toLowerCase();
  if (ct && !ct.includes("application/json") && !ct.includes("+json")) {
    throw Object.assign(new Error(`服务端返回了非 JSON 响应（${ct || "未知类型"}），可能被离线缓存或代理拦截`), {
      code: "invalid_response",
    });
  }
  const trimmed = text.trim();
  if (!trimmed || trimmed.startsWith("<")) {
    throw Object.assign(new Error("服务端返回了无效的空内容或 HTML 页面"), { code: "invalid_response" });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw Object.assign(new Error("服务端返回的 JSON 无法解析"), { code: "invalid_response" });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw Object.assign(new Error("服务端返回的 JSON 结构异常"), { code: "invalid_response" });
  }
  return parsed as Record<string, unknown>;
}

function buildAuthV2Payload(opts: {
  kind: "pigeon-room-join" | "pigeon-room-auth";
  scope: string;
  fpr: string;
  nonce: string;
  bundle: string | null;
}): Uint8Array {
  const enc = new TextEncoder();
  const scope = opts.scope.trim().replace(/\/+$/, "").toLowerCase();
  const bHash = opts.bundle ? toHex(sha256(enc.encode(opts.bundle))) : "-";
  return enc.encode(`${opts.kind}:v2:${scope}:${opts.fpr.toLowerCase()}:${opts.nonce}:${bHash}`);
}

const FATAL_CODES = new Set([
  "bad_secret",
  "not_allowed",
  "room_full",
  "kicked",
  "bad_config",
  "storage_not_configured",
  "mode_mismatch",
]);

const defaultFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

/** 探测指定 URL 是否为有效的密鸽 Serverless 单房间节点 */
export async function probeRoomEndpoint(
  urlInput: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<RoomHealthInfo> {
  // P1-06: 仅由显式 allowInsecure 控制非回环明文放行，绝不因传入包装 fetchImpl 隐式开启
  const allowInsecure = opts?.allowInsecure ?? false;
  const base = normalizeRoomHttpUrl(urlInput, { allowInsecure });
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const onExternalAbort = () => controller?.abort();
  if (opts?.signal) {
    if (opts.signal.aborted) {
      throw new Error("探测已取消");
    }
    opts.signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = controller ? setTimeout(() => controller.abort(), 8000) : null;
  try {
    const res = await fetchImpl(`${base}/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller?.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = `节点探针返回 HTTP ${res.status}`;
      try {
        const errJson = JSON.parse(text) as { error?: { message?: string } };
        if (errJson?.error?.message) msg = errJson.error.message;
      } catch {
        // 忽略非 JSON 错误体
      }
      throw new Error(msg);
    }
    const data = parseJsonResponseStrict(res, text);
    if (data.ok !== true || data.kind !== "pigeon-room") {
      throw new Error("该地址不是有效的密鸽单房间服务（缺少 pigeon-room 标识）");
    }
    if (data.mode !== "dm" && data.mode !== "group") {
      throw new Error("该房间节点返回了无效的房间模式（mode）");
    }
    const transports = Array.isArray(data.transport)
      ? data.transport.filter((t): t is RoomTransport => t === "ws" || t === "http")
      : ["http" as RoomTransport];
    const originScope = (() => {
      try {
        return new URL(base).origin.toLowerCase();
      } catch {
        return base.toLowerCase();
      }
    })();
    return {
      ok: true,
      kind: "pigeon-room",
      protocol: Number(data.protocol ?? 2),
      mode: data.mode,
      roomName: typeof data.room_name === "string" && data.room_name ? data.room_name : "密鸽加密房间",
      requiresSecret: Boolean(data.requires_secret),
      ...(data.join_approval === true ? { joinApproval: true } : {}),
      transports: transports.length > 0 ? transports : ["http"],
      limits: parseLimits(data.limits),
      roomScope: typeof data.room_scope === "string" && data.room_scope ? data.room_scope : originScope,
      storageReady: typeof data.storage_ready === "boolean" ? data.storage_ready : undefined,
    };
  } catch (e) {
    if (opts?.signal?.aborted) {
      throw new Error("探测已取消");
    }
    if (e instanceof Error && e.name === "AbortError") {
      throw new Error("连接房间节点超时，请检查地址或网络");
    }
    throw e instanceof Error ? e : new Error(String(e));
  } finally {
    if (timer) clearTimeout(timer);
    opts?.signal?.removeEventListener("abort", onExternalAbort);
  }
}

async function roomApiPost<T>(
  urlInput: string,
  path: string,
  body: unknown,
  token: string | undefined,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal; timeoutMs?: number },
): Promise<T> {
  const allowInsecure = opts?.allowInsecure ?? false;
  const base = normalizeRoomHttpUrl(urlInput, { allowInsecure });
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const onExternalAbort = () => controller?.abort();
  if (opts?.signal) {
    if (opts.signal.aborted) {
      throw Object.assign(new Error("请求已取消"), { code: "aborted" });
    }
    opts.signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = controller ? setTimeout(() => controller.abort(), opts?.timeoutMs ?? 12_000) : null;
  try {
    const res = await fetchImpl(`${base}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
      signal: controller?.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      let code = `http_${res.status}`;
      let message = `请求失败 (${res.status})`;
      try {
        const parsed = JSON.parse(text) as { error?: { code?: string; message?: string } };
        if (typeof parsed?.error?.code === "string") code = parsed.error.code;
        if (typeof parsed?.error?.message === "string") message = parsed.error.message;
      } catch {
        // 保留 HTTP 状态码
      }
      throw Object.assign(new Error(message), { code, status: res.status });
    }
    return parseJsonResponseStrict(res, text) as T;
  } catch (e) {
    if (opts?.signal?.aborted) {
      throw Object.assign(new Error("请求已取消"), { code: "aborted" });
    }
    if (e instanceof Error && e.name === "AbortError") {
      throw Object.assign(new Error("连接房间节点超时，请检查地址或网络"), { code: "timeout" });
    }
    throw e instanceof Error ? e : new Error(String(e));
  } finally {
    if (timer) clearTimeout(timer);
    opts?.signal?.removeEventListener("abort", onExternalAbort);
  }
}

function parsePendingApprovalPayload(raw: Record<string, unknown>, fallbackName: string): RoomPendingApprovalEvent {
  return {
    status: "pending_approval",
    pendingToken: String(raw.pending_token ?? ""),
    fingerprint: String(raw.fingerprint ?? ""),
    roomName: typeof raw.room_name === "string" && raw.room_name ? raw.room_name : fallbackName,
    requestedAt: Number(raw.requested_at ?? Date.now()),
    expiresAt: Number(raw.expires_at ?? Date.now()),
    note: typeof raw.note === "string" ? raw.note : "",
  };
}

/** 显式提交一次签名的 HTTP 入群请求（用于审批制群聊：区分 200 直接入群 vs 202 待审批） */
export async function submitSignedRoomJoin(
  urlInput: string,
  params: {
    identity: RelayIdentitySource;
    secret?: string;
    note?: string;
    roomScope?: string;
    fallbackRoomName?: string;
    fetchImpl?: typeof fetch;
    allowInsecure?: boolean;
    signal?: AbortSignal;
  },
): Promise<{ kind: "joined"; token: string; fingerprint: string; pendingJoinCount?: number } | { kind: "pending"; pending: RoomPendingApprovalEvent }> {
  const fetchImpl = params.fetchImpl ?? defaultFetch;
  const allowInsecure = params.allowInsecure ?? false;
  const base = normalizeRoomHttpUrl(urlInput, { allowInsecure });
  const scope = (params.roomScope || new URL(base).origin).toLowerCase();
  const fpr = params.identity.getFingerprint();
  const pub = params.identity.getPgpPublicKey();
  if (!fpr || !pub || !params.identity.canSign()) {
    throw new Error("请先解锁私钥，才能加入加密房间");
  }
  const ch = await roomApiPost<{ nonce: string }>(base, "/api/challenge", {}, undefined, fetchImpl, {
    allowInsecure,
    signal: params.signal,
  });
  const bundle = params.identity.getBundle();
  const payload = buildAuthV2Payload({
    kind: "pigeon-room-join",
    scope,
    fpr,
    nonce: ch.nonce,
    bundle,
  });
  const sig = await signDetachedB64(payload);
  const res = await roomApiPost<Record<string, unknown>>(
    base,
    "/api/join",
    {
      fingerprint: fpr,
      public_key: pub,
      bundle,
      sig_b64: sig,
      nonce: ch.nonce,
      secret: params.secret?.trim() || undefined,
      note: params.note?.trim() || undefined,
      auth_v: 2,
      room_scope: scope,
    },
    undefined,
    fetchImpl,
    { allowInsecure, signal: params.signal },
  );
  if (res.status === "pending_approval") {
    return {
      kind: "pending",
      pending: parsePendingApprovalPayload(res, params.fallbackRoomName ?? "加密群聊"),
    };
  }
  return {
    kind: "joined",
    token: String(res.token ?? ""),
    fingerprint: String(res.fingerprint ?? fpr),
    ...(typeof res.pending_join_count === "number" ? { pendingJoinCount: res.pending_join_count } : {}),
  };
}

export async function checkRoomJoinStatus(
  urlInput: string,
  pendingToken: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<RoomJoinStatusInfo> {
  const res = await roomApiPost<Record<string, unknown>>(urlInput, "/api/join-status", {}, pendingToken, fetchImpl, opts);
  const rawStatus = String(res.status ?? "expired");
  const status: RoomJoinStatusInfo["status"] =
    rawStatus === "pending" || rawStatus === "approved" || rawStatus === "rejected" ? rawStatus : "expired";
  return {
    status,
    fingerprint: String(res.fingerprint ?? ""),
    roomName: String(res.room_name ?? ""),
    ...(typeof res.requested_at === "number" ? { requestedAt: res.requested_at } : {}),
    ...(typeof res.expires_at === "number" ? { expiresAt: res.expires_at } : {}),
    ...(typeof res.decided_at === "number" ? { decidedAt: res.decided_at } : {}),
    ...(typeof res.reason === "string" && res.reason ? { reason: res.reason } : {}),
  };
}

export async function cancelRoomJoin(
  urlInput: string,
  pendingToken: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ cancelled: true; fingerprint: string }> {
  return roomApiPost<{ cancelled: true; fingerprint: string }>(
    urlInput,
    "/api/join-cancel",
    {},
    pendingToken,
    fetchImpl,
    opts,
  );
}

export async function listPendingJoins(
  urlInput: string,
  memberToken: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ pending: PendingJoinSummary[]; total: number }> {
  const res = await roomApiPost<{
    pending?: Array<{
      fingerprint: string;
      display_name?: string;
      pq_anchor?: string | null;
      note?: string;
      requested_at?: number;
      expires_at?: number;
    }>;
    total?: number;
  }>(urlInput, "/api/admin/pending", {}, memberToken, fetchImpl, opts);
  const items: PendingJoinSummary[] = (res.pending ?? []).map((p) => ({
    fingerprint: String(p.fingerprint ?? ""),
    displayName: typeof p.display_name === "string" && p.display_name ? p.display_name : `成员 ${String(p.fingerprint ?? "").slice(0, 8)}`,
    pqAnchor: typeof p.pq_anchor === "string" ? p.pq_anchor : null,
    note: typeof p.note === "string" ? p.note : "",
    requestedAt: Number(p.requested_at ?? 0),
    expiresAt: Number(p.expires_at ?? 0),
  }));
  return { pending: items, total: Number(res.total ?? items.length) };
}

export async function approvePendingJoin(
  urlInput: string,
  memberToken: string,
  targetFpr: string,
  expectedRequestedAt: number,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ approved: true; fingerprint: string; pendingJoinCount: number; roomMemberCount: number }> {
  const res = await roomApiPost<{
    approved: true;
    fingerprint: string;
    pending_join_count: number;
    room_member_count: number;
  }>(
    urlInput,
    "/api/admin/approve",
    { fingerprint: targetFpr, expected_requested_at: expectedRequestedAt },
    memberToken,
    fetchImpl,
    opts,
  );
  return {
    approved: true,
    fingerprint: res.fingerprint,
    pendingJoinCount: Number(res.pending_join_count ?? 0),
    roomMemberCount: Number(res.room_member_count ?? 0),
  };
}

export async function rejectPendingJoin(
  urlInput: string,
  memberToken: string,
  targetFpr: string,
  reason: string | undefined,
  expectedRequestedAt: number,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ rejected: true; fingerprint: string; pendingJoinCount: number }> {
  const res = await roomApiPost<{
    rejected: true;
    fingerprint: string;
    pending_join_count: number;
  }>(
    urlInput,
    "/api/admin/reject",
    { fingerprint: targetFpr, reason, expected_requested_at: expectedRequestedAt },
    memberToken,
    fetchImpl,
    opts,
  );
  return {
    rejected: true,
    fingerprint: res.fingerprint,
    pendingJoinCount: Number(res.pending_join_count ?? 0),
  };
}

export async function kickRoomMember(
  urlInput: string,
  memberToken: string,
  targetFpr: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ kicked: true; fingerprint: string }> {
  return roomApiPost<{ kicked: true; fingerprint: string }>(
    urlInput,
    "/api/admin/kick",
    { fingerprint: targetFpr },
    memberToken,
    fetchImpl,
    opts,
  );
}

export async function setRoomMemberRole(
  urlInput: string,
  memberToken: string,
  targetFpr: string,
  role: "admin" | "member",
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<{ updated: true; fingerprint: string; role: "admin" | "member" }> {
  return roomApiPost<{ updated: true; fingerprint: string; role: "admin" | "member" }>(
    urlInput,
    "/api/admin/role",
    { fingerprint: targetFpr, role },
    memberToken,
    fetchImpl,
    opts,
  );
}

export class RoomClient {
  readonly baseUrl: string;
  private secret: string;
  private readonly identity: RelayIdentitySource;
  private readonly handlers: RoomClientHandlers;
  private readonly getToken: () => string | null;
  private readonly setToken: (token: string) => void;
  private readonly fetchImpl: typeof fetch;
  private readonly socketFactory: (url: string) => WebSocketLike;
  private readonly pollIntervalMs: number;
  private readonly backgroundPollIntervalMs: number;
  private readonly requestTimeoutMs: number;
  private readonly wsHandshakeTimeoutMs: number;
  private readonly wsPongTimeoutMs: number;
  private readonly allowInsecure: boolean;
  private readonly expectedMode?: RoomMode;
  private joinNote: string;
  private joinApproval = false;

  status: RoomStatus = "disconnected";
  transport: RoomTransport;
  mode: RoomMode = "group";
  roomName = "";
  limits: RoomLimitsInfo | undefined;
  roomScope: string;

  private supportedTransports: RoomTransport[] = ["http"];
  private ws: WebSocketLike | null = null;
  private nonce = "";
  private closedByUser = false;
  private fatalStopped = false;
  private connGen = 0;
  private reconnectAttempt = 0;
  private wsConsecutiveFailures = 0;
  private wsAuthRetries = 0;
  private lastWsAuthKind: "auth" | "join" = "join";
  private everOnline = false;

  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimer: ReturnType<typeof setTimeout> | null = null;
  private helloTimer: ReturnType<typeof setTimeout> | null = null;
  private authTimer: ReturnType<typeof setTimeout> | null = null;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private wsSyncTimer: ReturnType<typeof setTimeout> | null = null;
  private visibilityCleanup: (() => void) | null = null;
  private httpSyncInFlight = false;
  private wsSyncInFlight = false;
  private wsSyncHasMore = false;
  private wsZeroProgressStreak = 0;
  private wsPageDelivered = 0;
  private wsPageAcked = 0;
  private lastMembersCache: RoomMemberInfo[] = [];
  private lastOnlineCache: string[] = [];
  private wsMemberAcc: RoomMemberInfo[] | null = null;
  private activeControllers = new Set<AbortController>();
  private deliveryChain: Promise<void> = Promise.resolve();
  private pendingLeave: { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> } | null =
    null;
  private pendingBundlePush: {
    expectedHash: string;
    resolve: (ok: boolean) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  } | null = null;
  private wsAckSeq = 0;
  private timedOutWsAckCount = 0;
  private pendingWsAck: {
    seq: number;
    legacySkipped: boolean;
    resolve: (acked: number) => void;
    timer: ReturnType<typeof setTimeout>;
  } | null = null;

  constructor(opts: RoomClientOptions) {
    // P1-06: 禁止根据 fetchImpl / socketFactory 注入隐式放行明文 http/ws
    this.allowInsecure = opts.allowInsecure ?? false;
    this.expectedMode = opts.expectedMode;
    this.joinNote = opts.joinNote?.trim() ?? "";
    this.joinApproval = opts.joinApproval === true;
    if (opts.preferAuth) this.everOnline = true;
    this.baseUrl = normalizeRoomHttpUrl(opts.url, { allowInsecure: this.allowInsecure });
    this.secret = opts.secret?.trim() ?? "";
    this.transport = opts.preferredTransport ?? "http";
    this.identity = opts.identity;
    this.handlers = opts.handlers;
    this.getToken = opts.getToken;
    this.setToken = opts.setToken;
    this.fetchImpl = opts.fetchImpl ?? defaultFetch;
    this.socketFactory = opts.socketFactory ?? ((u) => new WebSocket(u) as unknown as WebSocketLike);
    this.pollIntervalMs = opts.pollIntervalMs ?? 1800;
    this.backgroundPollIntervalMs = opts.backgroundPollIntervalMs ?? 8000;
    this.requestTimeoutMs = opts.requestTimeoutMs ?? 12_000;
    this.wsHandshakeTimeoutMs = opts.wsHandshakeTimeoutMs ?? 8_000;
    this.wsPongTimeoutMs = opts.wsPongTimeoutMs ?? 10_000;
    this.roomScope = (() => {
      try {
        return new URL(this.baseUrl).origin.toLowerCase();
      } catch {
        return this.baseUrl.toLowerCase();
      }
    })();
  }

  private isStale(gen: number): boolean {
    return gen !== this.connGen || this.closedByUser;
  }

  private enqueueDelivery(gen: number, task: () => void | Promise<void>): Promise<void> {
    this.deliveryChain = this.deliveryChain
      .then(async () => {
        if (this.isStale(gen)) return;
        await task();
      })
      .catch(() => {
        // 单个交付异常不阻断后续队列
      });
    return this.deliveryChain;
  }

  private updateStatus(status: RoomStatus, error: string | null = null) {
    this.status = status;
    this.handlers.onStatus?.(status, {
      transport: this.transport,
      error,
      roomName: this.roomName || undefined,
      mode: this.mode,
      limits: this.limits,
      roomScope: this.roomScope,
    });
  }

  setSecret(secret: string) {
    this.secret = secret.trim();
  }

  /** 启动连接：先探测 /health 再进入 WS 或 HTTP 自适应同步 */
  connect() {
    this.connGen += 1;
    const gen = this.connGen;
    this.abortAllRequests();
    this.stopTimers();
    this.closeSocketInternal();
    this.closedByUser = false;
    this.fatalStopped = false;
    this.wsConsecutiveFailures = 0;

    if (!this.identity.getFingerprint() || !this.identity.canSign()) {
      this.failFatal("locked", "私钥未解锁，无法连接加密房间");
      return;
    }

    this.updateStatus("connecting");
    void this.bootstrap(gen);
  }

  private async bootstrap(gen: number) {
    try {
      const health = await probeRoomEndpoint(this.baseUrl, this.fetchImpl, { allowInsecure: this.allowInsecure });
      if (this.isStale(gen)) return;
      if (health.storageReady === false) {
        this.failFatal("storage_not_configured", "该房间服务端尚未完成持久化存储配置（如 Upstash Redis）");
        return;
      }
      if (!this.assertModeMatches(health.mode)) return;
      this.mode = health.mode;
      this.roomName = health.roomName;
      if (health.joinApproval === true) this.joinApproval = true;
      this.supportedTransports = health.transports;
      if (health.limits) this.limits = health.limits;
      if (health.roomScope) this.roomScope = health.roomScope;
      // 连续 2 次 WS 握手/断连失败且节点支持 HTTP 时，自动切至 HTTP
      const preferWs = health.transports.includes("ws") && this.wsConsecutiveFailures < 2;
      this.transport = preferWs ? "ws" : "http";
      this.updateStatus("connecting");

      if (this.transport === "ws") {
        this.openWebSocket(gen);
      } else {
        await this.startHttpSession(gen);
      }
    } catch (e) {
      if (this.isStale(gen)) return;
      const msg = e instanceof Error ? e.message : String(e);
      this.handlers.onError?.("network", msg, false);
      this.scheduleReconnect(gen);
    }
  }

  disconnect() {
    this.connGen += 1;
    this.closedByUser = true;
    this.abortAllRequests();
    this.stopTimers();
    this.closeSocketInternal();
    this.rejectPendingLeave(new Error("连接已断开"));
    this.settlePendingBundlePush(false);
    this.resolvePendingWsAck(0);
    this.wsMemberAcc = null;
    this.reconnectAttempt = 0;
    this.wsConsecutiveFailures = 0;
    if (this.status !== "disconnected") {
      this.updateStatus("disconnected");
    }
  }

  private abortAllRequests() {
    for (const c of this.activeControllers) {
      try {
        c.abort();
      } catch {
        // 忽略
      }
    }
    this.activeControllers.clear();
  }

  private clearWsPhaseTimers() {
    if (this.helloTimer) {
      clearTimeout(this.helloTimer);
      this.helloTimer = null;
    }
    if (this.authTimer) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }
    if (this.pongTimer) {
      clearTimeout(this.pongTimer);
      this.pongTimer = null;
    }
  }

  private stopTimers() {
    this.clearWsPhaseTimers();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.wsSyncTimer) {
      clearTimeout(this.wsSyncTimer);
      this.wsSyncTimer = null;
    }
    this.wsSyncInFlight = false;
    this.wsSyncHasMore = false;
    if (this.visibilityCleanup) {
      this.visibilityCleanup();
      this.visibilityCleanup = null;
    }
  }

  private closeSocketInternal() {
    this.clearWsPhaseTimers();
    this.timedOutWsAckCount = 0;
    this.resolvePendingWsAck(0);
    if (this.ws) {
      const w = this.ws;
      this.ws = null;
      w.onclose = null;
      w.onerror = null;
      w.onmessage = null;
      w.onopen = null;
      try {
        w.close();
      } catch {
        // 忽略关闭异常
      }
    }
  }

  private failFatal(code: string, message: string) {
    this.fatalStopped = true;
    this.abortAllRequests();
    this.stopTimers();
    this.closeSocketInternal();
    this.updateStatus("error", message);
    this.handlers.onError?.(code, message, true);
  }

  private scheduleReconnect(gen: number) {
    if (this.isStale(gen) || this.fatalStopped) return;
    this.updateStatus("connecting");
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    const delay = Math.min(30_000, 1000 * 2 ** Math.min(this.reconnectAttempt, 5));
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      if (!this.isStale(gen) && !this.fatalStopped) {
        void this.bootstrap(gen);
      }
    }, delay);
  }

  private rejectPendingLeave(err: Error) {
    if (this.pendingLeave) {
      const p = this.pendingLeave;
      this.pendingLeave = null;
      clearTimeout(p.timer);
      p.reject(err);
    }
  }

  private settlePendingBundlePush(ok: boolean, err?: Error) {
    if (this.pendingBundlePush) {
      const p = this.pendingBundlePush;
      this.pendingBundlePush = null;
      clearTimeout(p.timer);
      if (err) p.reject(err);
      else p.resolve(ok);
    }
  }

  private assertModeMatches(mode: RoomMode): boolean {
    if (this.expectedMode && mode !== this.expectedMode) {
      this.failFatal(
        "mode_mismatch",
        `房间模式发生篡改或不匹配：预期 ${this.expectedMode === "dm" ? "私聊" : "群聊"}，服务端返回 ${mode === "dm" ? "私聊" : "群聊"}`,
      );
      return false;
    }
    return true;
  }

  private resolvePendingWsAck(acked: number) {
    if (this.pendingWsAck) {
      const p = this.pendingWsAck;
      this.pendingWsAck = null;
      clearTimeout(p.timer);
      p.resolve(acked);
    }
  }

  private normalizeRoomState(
    rawRoom: RawRoom,
    online: string[],
    membersOmitted?: boolean,
    onlineOmitted?: boolean,
    pendingJoinCount?: number,
  ): RoomStateEvent {
    const effectiveOnline = onlineOmitted && online.length === 0 ? this.lastOnlineCache : online;
    if (!onlineOmitted) {
      this.lastOnlineCache = effectiveOnline;
    }
    const mapped = mapRoomState(rawRoom, effectiveOnline, pendingJoinCount);
    if (membersOmitted && mapped.members.length === 0 && this.lastMembersCache.length > 0) {
      const onlineSet = new Set(effectiveOnline);
      return {
        ...mapped,
        members: this.lastMembersCache.map((m) => ({ ...m, online: onlineSet.has(m.fingerprint) })),
      };
    }
    if (mapped.members.length > 0) {
      this.lastMembersCache = mapped.members;
    }
    return mapped;
  }

  /** P1-21: 单通道受控 WS 下一页拉取（等待当前页交付与 ACK 完成，零进展时退避避免死循环） */
  private scheduleNextWsSync(gen: number) {
    if (this.isStale(gen) || !this.ws || this.status !== "online") return;
    if (!this.wsSyncHasMore || this.wsSyncInFlight) return;
    if (this.wsSyncTimer) return;

    const madeProgress = this.wsPageAcked > 0;
    if (madeProgress) {
      this.wsZeroProgressStreak = 0;
    } else if (this.wsPageDelivered > 0) {
      this.wsZeroProgressStreak += 1;
    }

    const delayMs =
      this.wsZeroProgressStreak === 0
        ? 0
        : Math.min(30_000, 3_000 * 2 ** Math.min(this.wsZeroProgressStreak - 1, 4));

    const fire = () => {
      this.wsSyncTimer = null;
      if (this.isStale(gen) || !this.ws || this.status !== "online") return;
      if (!this.wsSyncHasMore || this.wsSyncInFlight) return;
      this.wsSyncInFlight = true;
      this.wsSyncHasMore = false;
      this.wsPageDelivered = 0;
      this.wsPageAcked = 0;
      try {
        this.ws.send(JSON.stringify({ type: "sync", omit_members: this.lastMembersCache.length > 0 }));
      } catch {
        this.wsSyncInFlight = false;
      }
    };

    if (delayMs === 0) {
      fire();
    } else {
      this.wsSyncTimer = setTimeout(fire, delayMs);
    }
  }

  // ---------- WebSocket 传输（Cloudflare Workers Durable Object） ----------

  private openWebSocket(gen: number) {
    this.closeSocketInternal();
    this.wsAuthRetries = 0;
    let reachedOnline = false;
    try {
      this.ws = this.socketFactory(toRoomWsUrl(this.baseUrl, { allowInsecure: this.allowInsecure }));
    } catch {
      this.wsConsecutiveFailures += 1;
      if (this.supportedTransports.includes("http")) {
        this.transport = "http";
        void this.startHttpSession(gen);
      } else {
        this.scheduleReconnect(gen);
      }
      return;
    }
    const ws = this.ws;

    const triggerWsFallbackOrReconnect = () => {
      if (this.isStale(gen) || this.fatalStopped) return;
      if (!reachedOnline) {
        this.wsConsecutiveFailures += 1;
      }
      if (!reachedOnline && this.wsConsecutiveFailures >= 2 && this.supportedTransports.includes("http")) {
        this.transport = "http";
        this.updateStatus("connecting");
        void this.startHttpSession(gen);
        return;
      }
      this.scheduleReconnect(gen);
    };

    // hello 握手超时保护（P1-7）
    this.helloTimer = setTimeout(() => {
      if (this.isStale(gen) || this.ws !== ws) return;
      this.closeSocketInternal();
      triggerWsFallbackOrReconnect();
    }, this.wsHandshakeTimeoutMs);

    ws.onopen = () => {
      /* 等待 hello 帧 */
    };
    ws.onmessage = (ev) => {
      if (this.isStale(gen) || this.ws !== ws) return;
      if (this.pongTimer) {
        clearTimeout(this.pongTimer);
        this.pongTimer = null;
      }
      try {
        const frame = JSON.parse(String(ev.data)) as Record<string, unknown>;
        if (frame.type === "join_ok" || frame.type === "auth_ok") {
          reachedOnline = true;
          this.wsConsecutiveFailures = 0;
          this.everOnline = true;
        }
        this.handleWsFrame(gen, frame);
      } catch {
        // 忽略非法 JSON
      }
    };
    ws.onclose = () => {
      if (this.ws === ws) this.ws = null;
      this.clearWsPhaseTimers();
      if (this.pingTimer) {
        clearInterval(this.pingTimer);
        this.pingTimer = null;
      }
      this.rejectPendingLeave(new Error("WebSocket 在离房确认前关闭"));
      this.settlePendingBundlePush(false, new Error("WebSocket 在密钥束确认前关闭"));
      this.resolvePendingWsAck(0);
      this.wsMemberAcc = null;
      triggerWsFallbackOrReconnect();
    };
    ws.onerror = () => {};
  }

  private armWsAuthTimeout(gen: number) {
    if (this.authTimer) clearTimeout(this.authTimer);
    this.authTimer = setTimeout(() => {
      if (this.isStale(gen) || this.status === "online") return;
      this.wsConsecutiveFailures += 1;
      this.closeSocketInternal();
      if (this.wsConsecutiveFailures >= 2 && this.supportedTransports.includes("http")) {
        this.transport = "http";
        void this.startHttpSession(gen);
      } else {
        this.scheduleReconnect(gen);
      }
    }, this.wsHandshakeTimeoutMs);
  }

  private handleWsFrame(gen: number, frame: Record<string, unknown>) {
    if (this.isStale(gen)) return;
    const type = String(frame.type ?? "");
    switch (type) {
      case "hello": {
        if (this.helloTimer) {
          clearTimeout(this.helloTimer);
          this.helloTimer = null;
        }
        this.nonce = String(frame.nonce ?? "");
        if (typeof frame.room_name === "string" && frame.room_name) this.roomName = frame.room_name;
        if (frame.mode !== undefined) {
          if (frame.mode !== "dm" && frame.mode !== "group") {
            this.failFatal("invalid_response", "服务端 hello 帧包含无效的房间模式");
            return;
          }
          if (!this.assertModeMatches(frame.mode)) return;
          this.mode = frame.mode;
        }
        if (typeof frame.room_scope === "string" && frame.room_scope) this.roomScope = frame.room_scope;
        if (frame.join_approval === true) this.joinApproval = true;
        const parsedLimits = parseLimits(frame.limits);
        if (parsedLimits) this.limits = parsedLimits;
        this.tryWsAuth(gen);
        break;
      }
      case "join_pending": {
        this.clearWsPhaseTimers();
        this.fatalStopped = true;
        this.stopTimers();
        const info = parsePendingApprovalPayload(frame, this.roomName || "加密群聊");
        this.updateStatus("pending_approval", null);
        this.handlers.onPendingApproval?.(info);
        break;
      }
      case "pending_joins_updated": {
        const cnt = Number(frame.pending_join_count ?? 0);
        if (Number.isFinite(cnt) && cnt >= 0) {
          this.handlers.onPendingJoinsUpdated?.(cnt);
        }
        break;
      }
      case "join_decision": {
        const st = frame.status === "approved" || frame.status === "rejected" ? frame.status : null;
        if (st) {
          this.handlers.onJoinDecision?.(st, typeof frame.reason === "string" ? frame.reason : undefined);
        }
        break;
      }
      case "join_ok":
      case "auth_ok": {
        if (this.authTimer) {
          clearTimeout(this.authTimer);
          this.authTimer = null;
        }
        if (frame.room) {
          let initialMapped: RoomStateEvent;
          try {
            initialMapped = mapRoomState(
              frame.room as RawRoom,
              Array.isArray(frame.online) ? (frame.online as string[]) : [],
            );
          } catch (e) {
            this.failFatal("invalid_response", e instanceof Error ? e.message : String(e));
            return;
          }
          if (!this.assertModeMatches(initialMapped.mode)) return;
          this.mode = initialMapped.mode;
        }
        this.wsAuthRetries = 0;
        this.reconnectAttempt = 0;
        const token = typeof frame.token === "string" ? frame.token : "";
        if (token) this.setToken(token);
        this.startWsPing(gen);
        this.updateStatus("online");
        this.wsSyncInFlight = false;
        this.wsSyncHasMore = frame.has_more === true;
        this.wsPageDelivered = 0;
        this.wsPageAcked = 0;
        this.wsMemberAcc = null;
        let requestedNextMemberPage = false;
        if (frame.room) {
          requestedNextMemberPage = this.handleWsRoomSnapshotFrame(gen, frame);
        }
        // P1-21: 仅当无需继续翻成员页且服务端未发 page_end（旧版服务端）或页内消息全部处理完后才拉下一页
        if (!requestedNextMemberPage && frame.has_more === true && frame.page_end_supported !== true) {
          void this.enqueueDelivery(gen, () => {
            this.scheduleNextWsSync(gen);
          });
        }
        break;
      }
      case "room_state": {
        this.wsSyncInFlight = false;
        if (this.pendingBundlePush && typeof frame.bundle_hash === "string") {
          if (frame.bundle_hash === this.pendingBundlePush.expectedHash) {
            this.settlePendingBundlePush(true);
          } else {
            this.settlePendingBundlePush(false, new Error("服务端返回的密钥束哈希不匹配（bundle_hash）"));
          }
        }
        let requestedNextMemberPage = false;
        if (frame.room) {
          let checkedMode: RoomMode;
          try {
            checkedMode = mapRoomState(
              frame.room as RawRoom,
              Array.isArray(frame.online) ? (frame.online as string[]) : [],
            ).mode;
          } catch (e) {
            this.failFatal("invalid_response", e instanceof Error ? e.message : String(e));
            return;
          }
          if (!this.assertModeMatches(checkedMode)) return;
          requestedNextMemberPage = this.handleWsRoomSnapshotFrame(gen, frame);
        }
        if (frame.has_more === true) {
          this.wsSyncHasMore = true;
          if (!requestedNextMemberPage && frame.page_end_supported !== true) {
            void this.enqueueDelivery(gen, () => {
              this.scheduleNextWsSync(gen);
            });
          }
        }
        break;
      }
      case "page_end": {
        this.wsSyncInFlight = false;
        if (frame.has_more === true) this.wsSyncHasMore = true;
        if (!this.wsMemberAcc) {
          void this.enqueueDelivery(gen, () => {
            this.scheduleNextWsSync(gen);
          });
        }
        break;
      }
      case "message": {
        const from = String(frame.from ?? "");
        const msgId = String(frame.msg_id ?? "");
        const blocks = Array.isArray(frame.blocks) ? (frame.blocks as string[]) : [];
        const createdAt = Number(frame.created_at ?? Date.now());
        const queueId = typeof frame.queue_id === "string" && frame.queue_id ? frame.queue_id : undefined;
        if (frame.oversized === true && queueId) {
          this.wsPageDelivered += 1;
          void this.enqueueDelivery(gen, async () => {
            this.handlers.onError?.(
              "oversized_message",
              `跳过一条超出单页上限（${Number(frame.byte_size ?? 0)} B）的历史超大房间消息（${msgId}）`,
              false,
            );
            await this.ack([queueId]);
          });
          break;
        }
        this.wsPageDelivered += 1;
        void this.enqueueDelivery(gen, () => this.handlers.onMessage?.(from, msgId, blocks, createdAt, queueId));
        break;
      }
      case "sent_ack": {
        const failed = Array.isArray(frame.failed_recipients)
          ? (frame.failed_recipients as RoomSendFailureRecipient[])
          : undefined;
        this.handlers.onSentAck?.(
          String(frame.msg_id ?? ""),
          Number(frame.delivered ?? 0),
          Number(frame.queued ?? 0),
          failed,
        );
        break;
      }
      case "left": {
        if (this.pendingLeave) {
          const p = this.pendingLeave;
          this.pendingLeave = null;
          clearTimeout(p.timer);
          p.resolve();
        }
        break;
      }
      case "ack_ok": {
        // P1-21: 严格关联 ack_seq 请求序号，丢弃已超时旧请求的迟到回执；兼容旧服务端时亦扣除已超时未回报数量
        const incomingSeq =
          typeof frame.ack_seq === "number" && Number.isFinite(frame.ack_seq) ? frame.ack_seq : undefined;
        if (incomingSeq !== undefined) {
          if (!this.pendingWsAck || incomingSeq !== this.pendingWsAck.seq) {
            break;
          }
        } else if (this.timedOutWsAckCount > 0) {
          this.timedOutWsAckCount -= 1;
          // P1-21: 标记当前挂起请求已消费过一次旧服务端无序回执，避免若旧回执永久丢失时本请求超时再次累加造成级联吞没
          if (this.pendingWsAck) {
            this.pendingWsAck.legacySkipped = true;
          }
          break;
        }
        const confirmed = Number(frame.acked ?? 0);
        this.resolvePendingWsAck(Number.isFinite(confirmed) && confirmed > 0 ? confirmed : 0);
        break;
      }
      case "pong":
        break;
      case "error": {
        const code = String(frame.code ?? "error");
        const message = String(frame.message ?? "连接出错");
        const errMsgId = typeof frame.msg_id === "string" ? frame.msg_id : null;
        if (typeof frame.nonce === "string" && frame.nonce) {
          this.nonce = frame.nonce;
        }
        if (code === "bundle_too_large" && this.pendingBundlePush) {
          this.settlePendingBundlePush(false, new Error(message || "密钥束超过房间大小上限"));
          this.handlers.onError?.(code, message, false);
          return;
        }
        if (errMsgId) {
          this.handlers.onSendError?.(errMsgId, code, message);
          return;
        }
        if (code === "bad_token") {
          // 令牌失效先尝试已加入成员的签名 auth（兼容房间口令轮换），收到 unknown_member 再走 join（P1-2）
          this.setToken("");
          if (this.wsAuthRetries < 3 && this.nonce) {
            this.wsAuthRetries += 1;
            void this.sendWsAuth(gen);
            return;
          }
        }
        if (code === "unknown_member") {
          this.setToken("");
          if (this.mode === "group" && this.everOnline) {
            this.failFatal("kicked", "你已不再是该群聊成员（可能已被管理员移出），如需重新加入请手动重新申请");
            return;
          }
          if (this.wsAuthRetries < 3 && this.nonce) {
            this.wsAuthRetries += 1;
            void this.sendWsJoin(gen);
            return;
          }
        }
        if ((code === "bad_nonce" || code === "bad_sig") && this.status !== "online") {
          if (this.wsAuthRetries < 3 && this.nonce) {
            this.wsAuthRetries += 1;
            if (this.lastWsAuthKind === "auth") {
              void this.sendWsAuth(gen);
            } else {
              void this.sendWsJoin(gen);
            }
            return;
          }
        }
        if (FATAL_CODES.has(code)) {
          this.failFatal(code, message);
          return;
        }
        this.handlers.onError?.(code, message, false);
        break;
      }
      default:
        break;
    }
  }

  /** P1-20: 处理 WS 分页成员快照，未翻完前继续按游标拉取，翻完后一次性完整交付 onRoomState */
  private handleWsRoomSnapshotFrame(gen: number, frame: Record<string, unknown>): boolean {
    const rawRoom = frame.room as RawRoom;
    const online = Array.isArray(frame.online) ? (frame.online as string[]) : [];
    const membersOmitted = frame.members_omitted === true;
    const onlineOmitted = frame.online_omitted === true;
    const membersHasMore = frame.members_has_more === true;
    const nextCursor = typeof frame.members_next_cursor === "number" ? frame.members_next_cursor : null;
    const pendingJoinCount =
      typeof frame.pending_join_count === "number" ? frame.pending_join_count : undefined;

    if (membersHasMore && nextCursor !== null && this.ws && this.status === "online") {
      if (!onlineOmitted) {
        this.lastOnlineCache = online;
      }
      const mapped = mapRoomState(rawRoom, online);
      this.wsMemberAcc = this.wsMemberAcc ? mergeRoomMembers(this.wsMemberAcc, mapped.members) : [...mapped.members];
      this.wsSyncInFlight = true;
      try {
        this.ws.send(JSON.stringify({ type: "sync", members_cursor: nextCursor }));
        return true;
      } catch {
        this.wsSyncInFlight = false;
        return false;
      }
    }

    let finalState: RoomStateEvent;
    if (this.wsMemberAcc && !membersOmitted) {
      const effectiveOnline = onlineOmitted && online.length === 0 ? this.lastOnlineCache : online;
      if (!onlineOmitted) {
        this.lastOnlineCache = effectiveOnline;
      }
      const mapped = mapRoomState(rawRoom, effectiveOnline);
      const onlineSet = new Set(effectiveOnline);
      const fullMembers = mergeRoomMembers(this.wsMemberAcc, mapped.members).map((m) => ({
        ...m,
        online: onlineSet.has(m.fingerprint),
      }));
      this.wsMemberAcc = null;
      this.lastMembersCache = fullMembers;
      finalState = {
        ...mapped,
        members: fullMembers,
        online: effectiveOnline,
        ...(pendingJoinCount !== undefined ? { pendingJoinCount } : {}),
      };
    } else {
      this.wsMemberAcc = null;
      finalState = this.normalizeRoomState(rawRoom, online, membersOmitted, onlineOmitted, pendingJoinCount);
    }

    void this.enqueueDelivery(gen, () => this.handlers.onRoomState?.(finalState));
    return false;
  }

  private tryWsAuth(gen: number) {
    if (this.isStale(gen)) return;
    if (!this.identity.getFingerprint() || !this.identity.canSign()) {
      this.failFatal("locked", "私钥未解锁，无法连接加密房间");
      return;
    }
    this.armWsAuthTimeout(gen);
    const token = this.getToken();
    if (token) {
      this.ws?.send(JSON.stringify({ type: "resume", token }));
      return;
    }
    if (this.everOnline) {
      void this.sendWsAuth(gen);
    } else {
      void this.sendWsJoin(gen);
    }
  }

  private async sendWsAuth(gen: number) {
    const fpr = this.identity.getFingerprint();
    if (!fpr || !this.identity.canSign()) return;
    this.lastWsAuthKind = "auth";
    const nonce = this.nonce;
    const bundle = this.identity.getBundle();
    try {
      const payload = buildAuthV2Payload({
        kind: "pigeon-room-auth",
        scope: this.roomScope,
        fpr,
        nonce,
        bundle,
      });
      const sig = await signDetachedB64(payload);
      if (this.isStale(gen) || !this.ws) return;
      this.armWsAuthTimeout(gen);
      this.ws.send(
        JSON.stringify({
          type: "auth",
          fingerprint: fpr,
          bundle,
          sig_b64: sig,
          auth_v: 2,
          room_scope: this.roomScope,
        }),
      );
    } catch (e) {
      if (!this.isStale(gen)) {
        this.failFatal("internal", e instanceof Error ? e.message : String(e));
      }
    }
  }

  private async sendWsJoin(gen: number) {
    const fpr = this.identity.getFingerprint();
    const pub = this.identity.getPgpPublicKey();
    if (!fpr || !pub || !this.identity.canSign()) return;
    this.lastWsAuthKind = "join";
    const nonce = this.nonce;
    const bundle = this.identity.getBundle();
    try {
      const payload = buildAuthV2Payload({
        kind: "pigeon-room-join",
        scope: this.roomScope,
        fpr,
        nonce,
        bundle,
      });
      const sig = await signDetachedB64(payload);
      if (this.isStale(gen) || !this.ws) return;
      this.armWsAuthTimeout(gen);
      this.ws.send(
        JSON.stringify({
          type: "join",
          fingerprint: fpr,
          public_key: pub,
          bundle,
          sig_b64: sig,
          secret: this.secret || undefined,
          note: this.joinNote || undefined,
          auth_v: 2,
          room_scope: this.roomScope,
        }),
      );
    } catch (e) {
      if (!this.isStale(gen)) {
        this.failFatal("internal", e instanceof Error ? e.message : String(e));
      }
    }
  }

  private startWsPing(gen: number) {
    if (this.pingTimer) clearInterval(this.pingTimer);
    this.pingTimer = setInterval(() => {
      if (this.isStale(gen) || !this.ws || this.status !== "online") return;
      try {
        this.ws.send(JSON.stringify({ type: "ping" }));
        if (this.pongTimer) clearTimeout(this.pongTimer);
        this.pongTimer = setTimeout(() => {
          if (this.isStale(gen)) return;
          // 心跳无响应：主动关闭触发重连（P1-7）
          this.closeSocketInternal();
          this.scheduleReconnect(gen);
        }, this.wsPongTimeoutMs);
      } catch {
        this.closeSocketInternal();
        this.scheduleReconnect(gen);
      }
    }, 25_000);
  }

  // ---------- HTTP 自适应同步传输（Vercel Serverless Functions） ----------

  private async httpPost<T>(path: string, body: unknown, token?: string, timeoutMs = this.requestTimeoutMs): Promise<T> {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    if (controller) this.activeControllers.add(controller);
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(body),
        signal: controller?.signal,
      });
      const text = await res.text();
      if (!res.ok) {
        let code = `http_${res.status}`;
        let message = `请求失败 (${res.status})`;
        try {
          const parsed = JSON.parse(text) as { error?: { code?: string; message?: string } };
          if (typeof parsed?.error?.code === "string") code = parsed.error.code;
          if (typeof parsed?.error?.message === "string") message = parsed.error.message;
        } catch {
          // 保留 HTTP 状态码
        }
        const err = new Error(message) as Error & { code?: string };
        err.code = code;
        throw err;
      }
      return parseJsonResponseStrict(res, text) as T;
    } catch (e) {
      if (e instanceof Error && e.name === "AbortError") {
        throw Object.assign(new Error("请求超时或连接已中止"), { code: "timeout" });
      }
      throw e;
    } finally {
      if (timer) clearTimeout(timer);
      if (controller) this.activeControllers.delete(controller);
    }
  }

  private async startHttpSession(gen: number) {
    if (this.isStale(gen) || this.fatalStopped) return;
    const existingToken = this.getToken();
    let hadToken = false;
    if (existingToken) {
      hadToken = true;
      try {
        await this.runHttpSyncOnce(gen, existingToken);
        if (this.isStale(gen)) return;
        this.reconnectAttempt = 0;
        this.everOnline = true;
        this.updateStatus("online");
        this.installHttpPollLoop(gen);
        return;
      } catch (e) {
        if (this.isStale(gen)) return;
        const code = (e as { code?: string }).code ?? "";
        if (code === "bad_token" || code === "not_member") {
          this.setToken("");
        } else if (FATAL_CODES.has(code)) {
          this.failFatal(code, e instanceof Error ? e.message : String(e));
          return;
        } else {
          this.scheduleReconnect(gen);
          return;
        }
      }
    }

    const fpr = this.identity.getFingerprint();
    const pub = this.identity.getPgpPublicKey();
    if (!fpr || !pub || !this.identity.canSign()) {
      this.failFatal("locked", "私钥未解锁，无法连接加密房间");
      return;
    }

    // 令牌失效或曾上线过时，先尝试签名 auth（兼容房间口令轮换），仅 unknown_member 回退 join（P1-2）
    if (hadToken || this.everOnline) {
      try {
        const ch = await this.httpPost<{ nonce: string }>("/api/challenge", {});
        if (this.isStale(gen)) return;
        const bundle = this.identity.getBundle();
        const payload = buildAuthV2Payload({
          kind: "pigeon-room-auth",
          scope: this.roomScope,
          fpr,
          nonce: ch.nonce,
          bundle,
        });
        const sig = await signDetachedB64(payload);
        if (this.isStale(gen)) return;
        const authed = await this.httpPost<{
          token: string;
          room: RawRoom;
          online: string[];
          messages?: RawWireMessage[];
          has_more?: boolean;
        }>("/api/auth", {
          fingerprint: fpr,
          bundle,
          sig_b64: sig,
          nonce: ch.nonce,
          auth_v: 2,
          room_scope: this.roomScope,
        });
        if (this.isStale(gen)) return;
        await this.finishHttpLogin(gen, authed);
        return;
      } catch (e) {
        if (this.isStale(gen)) return;
        const code = (e as { code?: string }).code ?? "network";
        if (code !== "unknown_member") {
          const message = e instanceof Error ? e.message : String(e);
          if (FATAL_CODES.has(code)) {
            this.failFatal(code, message);
          } else {
            this.handlers.onError?.(code, message, false);
            this.scheduleReconnect(gen);
          }
          return;
        }
        if (this.mode === "group" && this.everOnline) {
          this.failFatal("kicked", "你已不再是该群聊成员（可能已被管理员移出），如需重新加入请手动重新申请");
          return;
        }
        // unknown_member → 走下方 join
      }
    }

    try {
      const ch = await this.httpPost<{ nonce: string }>("/api/challenge", {});
      if (this.isStale(gen)) return;
      const bundle = this.identity.getBundle();
      const payload = buildAuthV2Payload({
        kind: "pigeon-room-join",
        scope: this.roomScope,
        fpr,
        nonce: ch.nonce,
        bundle,
      });
      const sig = await signDetachedB64(payload);
      if (this.isStale(gen)) return;
      const joined = await this.httpPost<Record<string, unknown>>("/api/join", {
        fingerprint: fpr,
        public_key: pub,
        bundle,
        sig_b64: sig,
        nonce: ch.nonce,
        secret: this.secret || undefined,
        note: this.joinNote || undefined,
        auth_v: 2,
        room_scope: this.roomScope,
      });
      if (this.isStale(gen)) return;
      if (joined.status === "pending_approval") {
        this.fatalStopped = true;
        this.stopTimers();
        const info = parsePendingApprovalPayload(joined, this.roomName || "加密群聊");
        this.updateStatus("pending_approval", null);
        this.handlers.onPendingApproval?.(info);
        return;
      }
      await this.finishHttpLogin(
        gen,
        joined as {
          token: string;
          room: RawRoom;
          online: string[];
          messages?: RawWireMessage[];
          has_more?: boolean;
          pending_join_count?: number;
          members_omitted?: boolean;
          online_omitted?: boolean;
          members_has_more?: boolean;
          members_next_cursor?: number | null;
        },
      );
    } catch (e) {
      if (this.isStale(gen)) return;
      const code = (e as { code?: string }).code ?? "network";
      const message = e instanceof Error ? e.message : String(e);
      if (FATAL_CODES.has(code)) {
        this.failFatal(code, message);
      } else {
        this.handlers.onError?.(code, message, false);
        this.scheduleReconnect(gen);
      }
    }
  }

  private async finishHttpLogin(
    gen: number,
    res: {
      token: string;
      room: RawRoom;
      online: string[];
      messages?: RawWireMessage[];
      has_more?: boolean;
      pending_join_count?: number;
      members_omitted?: boolean;
      online_omitted?: boolean;
      members_has_more?: boolean;
      members_next_cursor?: number | null;
    },
  ) {
    this.setToken(res.token);
    this.reconnectAttempt = 0;
    this.everOnline = true;
    this.updateStatus("online");
    const hasMore = await this.deliverHttpResponseWithMemberPagination(gen, res.token, res);
    if (this.isStale(gen) || this.fatalStopped) return;
    if (hasMore) {
      await this.drainAdditionalHttpPages(gen, res.token);
    }
    if (this.isStale(gen) || this.fatalStopped) return;
    this.installHttpPollLoop(gen);
  }

  /** P1-20 & P1-17: 校验模式并按需翻完所有成员分页，再统一交付完整成员目录与消息 */
  private async deliverHttpResponseWithMemberPagination(
    gen: number,
    token: string,
    res: {
      room: RawRoom;
      online: string[];
      messages?: RawWireMessage[];
      has_more?: boolean;
      pending_join_count?: number;
      members_omitted?: boolean;
      online_omitted?: boolean;
      members_has_more?: boolean;
      members_next_cursor?: number | null;
    },
  ): Promise<boolean> {
    const pendingJoinCount =
      typeof res.pending_join_count === "number" ? res.pending_join_count : undefined;
    let firstState: RoomStateEvent;
    try {
      firstState = this.normalizeRoomState(
        res.room,
        res.online ?? [],
        res.members_omitted === true,
        res.online_omitted === true,
        pendingJoinCount,
      );
    } catch (e) {
      this.failFatal("invalid_response", e instanceof Error ? e.message : String(e));
      return false;
    }
    if (!this.assertModeMatches(firstState.mode)) return false;

    if (res.members_has_more === true && typeof res.members_next_cursor === "number") {
      let accMembers = [...firstState.members];
      const allMsgs: RawWireMessage[] = [...(res.messages ?? [])];
      let latestOnline = [...firstState.online];
      let latestRoom = firstState;
      let hasMoreMsgs = res.has_more === true;
      let cursor: number | null = res.members_next_cursor;

      for (let pageIdx = 0; pageIdx < 32 && cursor !== null; pageIdx += 1) {
        if (this.isStale(gen) || this.fatalStopped) return false;
        type SyncPageResp = {
          room: RawRoom;
          online: string[];
          messages: RawWireMessage[];
          has_more?: boolean;
          members_omitted?: boolean;
          online_omitted?: boolean;
          members_has_more?: boolean;
          members_next_cursor?: number | null;
        };
        const nextPage: SyncPageResp = await this.httpPost<SyncPageResp>("/api/sync", { members_cursor: cursor }, token);
        if (this.isStale(gen) || this.fatalStopped) return false;
        const pageOnline =
          nextPage.online_omitted === true && (!nextPage.online || nextPage.online.length === 0)
            ? latestOnline
            : (nextPage.online ?? []);
        let nextMapped: RoomStateEvent;
        try {
          nextMapped = mapRoomState(nextPage.room, pageOnline);
        } catch (e) {
          this.failFatal("invalid_response", e instanceof Error ? e.message : String(e));
          return false;
        }
        if (!this.assertModeMatches(nextMapped.mode)) return false;
        accMembers = mergeRoomMembers(accMembers, nextMapped.members);
        if (nextPage.online_omitted !== true) {
          latestOnline = nextPage.online ?? [];
        }
        latestRoom = nextMapped;
        if (nextPage.messages?.length) allMsgs.push(...nextPage.messages);
        hasMoreMsgs = nextPage.has_more === true;
        if (
          nextPage.members_has_more === true &&
          typeof nextPage.members_next_cursor === "number" &&
          nextPage.members_next_cursor > cursor
        ) {
          cursor = nextPage.members_next_cursor;
        } else {
          cursor = null;
        }
      }

      const onlineSet = new Set(latestOnline);
      const finalMembers = accMembers.map((m) => ({ ...m, online: onlineSet.has(m.fingerprint) }));
      this.lastMembersCache = finalMembers;
      this.lastOnlineCache = [...latestOnline];
      const combinedState: RoomStateEvent = {
        ...latestRoom,
        members: finalMembers,
        online: latestOnline,
        ...(pendingJoinCount !== undefined ? { pendingJoinCount } : {}),
      };
      await this.enqueueDelivery(gen, () => this.handlers.onRoomState?.(combinedState));
      for (const m of allMsgs) {
        if (m.oversized === true && m.queue_id) {
          await this.enqueueDelivery(gen, async () => {
            this.handlers.onError?.(
              "oversized_message",
              `跳过一条超出单页上限（${Number(m.byte_size ?? 0)} B）的历史超大房间消息（${m.msg_id}）`,
              false,
            );
            await this.ack([m.queue_id!]);
          });
          continue;
        }
        await this.enqueueDelivery(gen, () =>
          this.handlers.onMessage?.(m.from, m.msg_id, m.blocks, m.created_at, m.queue_id),
        );
      }
      return hasMoreMsgs;
    }

    await this.enqueueDelivery(gen, () => this.handlers.onRoomState?.(firstState));
    for (const m of res.messages ?? []) {
      if (m.oversized === true && m.queue_id) {
        await this.enqueueDelivery(gen, async () => {
          this.handlers.onError?.(
            "oversized_message",
            `跳过一条超出单页上限（${Number(m.byte_size ?? 0)} B）的历史超大房间消息（${m.msg_id}）`,
            false,
          );
          await this.ack([m.queue_id!]);
        });
        continue;
      }
      await this.enqueueDelivery(gen, () =>
        this.handlers.onMessage?.(m.from, m.msg_id, m.blocks, m.created_at, m.queue_id),
      );
    }
    return res.has_more === true;
  }

  private async deliverBatchSequential(
    gen: number,
    rawRoom: RawRoom,
    online: string[],
    msgs: RawWireMessage[],
    membersOmitted?: boolean,
    onlineOmitted?: boolean,
    pendingJoinCount?: number,
  ): Promise<boolean> {
    let roomState: RoomStateEvent;
    try {
      roomState = this.normalizeRoomState(rawRoom, online, membersOmitted, onlineOmitted, pendingJoinCount);
    } catch (e) {
      this.failFatal("invalid_response", e instanceof Error ? e.message : String(e));
      return false;
    }
    if (!this.assertModeMatches(roomState.mode)) return false;
    await this.enqueueDelivery(gen, () => this.handlers.onRoomState?.(roomState));
    for (const m of msgs) {
      if (m.oversized === true && m.queue_id) {
        await this.enqueueDelivery(gen, async () => {
          this.handlers.onError?.(
            "oversized_message",
            `跳过一条超出单页上限（${Number(m.byte_size ?? 0)} B）的历史超大房间消息（${m.msg_id}）`,
            false,
          );
          await this.ack([m.queue_id!]);
        });
        continue;
      }
      await this.enqueueDelivery(gen, () =>
        this.handlers.onMessage?.(m.from, m.msg_id, m.blocks, m.created_at, m.queue_id),
      );
    }
    return true;
  }

  private async drainAdditionalHttpPages(gen: number, token: string): Promise<void> {
    for (let page = 0; page < 16; page++) {
      if (this.isStale(gen) || this.fatalStopped) return;
      const synced = await this.httpPost<{
        room: RawRoom;
        online: string[];
        messages: RawWireMessage[];
        has_more?: boolean;
        pending_join_count?: number;
        members_omitted?: boolean;
        online_omitted?: boolean;
      }>("/api/sync", { omit_members: this.lastMembersCache.length > 0 }, token);
      if (this.isStale(gen) || this.fatalStopped) return;
      const ok = await this.deliverBatchSequential(
        gen,
        synced.room,
        synced.online ?? [],
        synced.messages ?? [],
        synced.members_omitted === true,
        synced.online_omitted === true,
        typeof synced.pending_join_count === "number" ? synced.pending_join_count : undefined,
      );
      if (!ok || !synced.has_more || !synced.messages?.length) break;
    }
  }

  private async runHttpSyncOnce(gen: number, tokenOverride?: string): Promise<void> {
    if (this.httpSyncInFlight || this.isStale(gen)) return;
    const token = tokenOverride ?? this.getToken();
    if (!token) throw Object.assign(new Error("缺少令牌"), { code: "bad_token" });
    this.httpSyncInFlight = true;
    try {
      const synced = await this.httpPost<{
        room: RawRoom;
        online: string[];
        messages: RawWireMessage[];
        has_more?: boolean;
        pending_join_count?: number;
        members_omitted?: boolean;
        online_omitted?: boolean;
        members_has_more?: boolean;
        members_next_cursor?: number | null;
      }>("/api/sync", { bundle: this.identity.getBundle() }, token);
      if (this.isStale(gen)) return;
      const hasMore = await this.deliverHttpResponseWithMemberPagination(gen, token, synced);
      if (hasMore && !this.isStale(gen) && !this.fatalStopped) {
        await this.drainAdditionalHttpPages(gen, token);
      }
    } finally {
      this.httpSyncInFlight = false;
    }
  }

  private installHttpPollLoop(gen: number) {
    if (this.isStale(gen) || this.fatalStopped || this.transport !== "http") return;
    if (this.pollTimer) clearTimeout(this.pollTimer);
    const scheduleNext = () => {
      if (this.isStale(gen) || this.fatalStopped || this.transport !== "http") return;
      const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
      const interval = hidden ? this.backgroundPollIntervalMs : this.pollIntervalMs;
      this.pollTimer = setTimeout(async () => {
        if (this.isStale(gen) || this.fatalStopped) return;
        try {
          await this.runHttpSyncOnce(gen);
          if (this.isStale(gen)) return;
          if (this.status !== "online") this.updateStatus("online");
          scheduleNext();
        } catch (e) {
          if (this.isStale(gen)) return;
          const code = (e as { code?: string }).code ?? "";
          if (code === "bad_token" || code === "not_member") {
            this.setToken("");
            void this.startHttpSession(gen);
            return;
          }
          if (FATAL_CODES.has(code)) {
            this.failFatal(code, e instanceof Error ? e.message : String(e));
            return;
          }
          this.scheduleReconnect(gen);
        }
      }, interval);
    };

    if (typeof window !== "undefined" && !this.visibilityCleanup) {
      const onFocus = () => {
        if (!this.isStale(gen) && this.status === "online" && this.transport === "http") {
          void this.runHttpSyncOnce(gen).catch(() => {});
        }
      };
      window.addEventListener("focus", onFocus);
      const onVis = () => {
        if (typeof document !== "undefined" && document.visibilityState === "visible") onFocus();
      };
      document.addEventListener("visibilitychange", onVis);
      this.visibilityCleanup = () => {
        window.removeEventListener("focus", onFocus);
        document.removeEventListener("visibilitychange", onVis);
      };
    }

    scheduleNext();
  }

  // ---------- 业务发送、显式队列 ACK、主动同步与确认离房 ----------

  /** 主动向服务端同步最新密钥束（如密钥轮换或自吊销后立即发布，P1-19 严格校验 bundle_hash 回执） */
  async pushBundleNow(): Promise<boolean> {
    if (this.status !== "online") return false;
    const bundle = this.identity.getBundle();
    if (!bundle) return false;
    const expectedHash = toHex(sha256(new TextEncoder().encode(bundle)));
    if (this.transport === "ws" && this.ws) {
      return await new Promise<boolean>((resolve, reject) => {
        this.settlePendingBundlePush(false);
        const timer = setTimeout(() => {
          this.pendingBundlePush = null;
          // P1-19: 未收到匹配 bundle_hash 回执即视为未确认，绝不乐观返回 true
          resolve(false);
        }, 4000);
        this.pendingBundlePush = { expectedHash, resolve, reject, timer };
        try {
          this.ws!.send(JSON.stringify({ type: "sync", bundle }));
        } catch (e) {
          this.settlePendingBundlePush(false, e instanceof Error ? e : new Error(String(e)));
        }
      });
    }
    const token = this.getToken();
    if (!token) return false;
    const res = await this.httpPost<{ bundle_hash?: string | null }>("/api/sync", { bundle }, token);
    if (typeof res.bundle_hash !== "string" || res.bundle_hash !== expectedHash) {
      throw new Error("服务端未确认最新密钥束更新（缺少或不匹配的 bundle_hash）");
    }
    return true;
  }

  /** 客户端本地可靠落库后显式幂等 ACK 删除服务端待收消息（P0-5, P1-21） */
  async ack(queueIds: string[]): Promise<void> {
    const clean = [...new Set(queueIds.filter((id) => typeof id === "string" && id.trim().length > 0))];
    if (clean.length === 0) return;
    if (this.transport === "ws" && this.ws && this.status === "online") {
      try {
        const seq = ++this.wsAckSeq;
        const confirmed = await new Promise<number>((resolve) => {
          if (this.pendingWsAck) {
            if (!this.pendingWsAck.legacySkipped) {
              this.timedOutWsAckCount += 1;
            }
            this.resolvePendingWsAck(0);
          }
          const timer = setTimeout(() => {
            if (this.pendingWsAck && this.pendingWsAck.seq === seq) {
              const skipped = this.pendingWsAck.legacySkipped;
              this.pendingWsAck = null;
              if (!skipped) {
                this.timedOutWsAckCount += 1;
              }
              resolve(0);
            }
          }, 1500);
          this.pendingWsAck = { seq, legacySkipped: false, resolve, timer };
          this.ws!.send(JSON.stringify({ type: "ack", queue_ids: clean, ack_seq: seq }));
        });
        if (confirmed > 0) {
          this.wsPageAcked += confirmed;
        }
      } catch {
        this.resolvePendingWsAck(0);
      }
      return;
    }
    const token = this.getToken();
    if (!token) return;
    await this.httpPost("/api/ack", { queue_ids: clean }, token);
  }

  /** 发送密文块（WS 同步提交，HTTP 异步提交并触发 onSentAck / onSendError） */
  send(msgId: string, blocks: string[]): boolean {
    if (this.status !== "online") return false;
    const gen = this.connGen;
    if (this.transport === "ws") {
      if (!this.ws) return false;
      try {
        this.ws.send(JSON.stringify({ type: "send", msg_id: msgId, blocks }));
        return true;
      } catch (e) {
        this.handlers.onSendError?.(msgId, "ws_send_failed", e instanceof Error ? e.message : String(e));
        return false;
      }
    }
    const token = this.getToken();
    if (!token) return false;
    void (async () => {
      try {
        const ack = await this.httpPost<{
          msg_id: string;
          delivered: number;
          queued: number;
          failed_recipients?: RoomSendFailureRecipient[];
        }>("/api/send", { msg_id: msgId, blocks }, token);
        if (this.isStale(gen)) return;
        this.handlers.onSentAck?.(ack.msg_id, ack.delivered, ack.queued, ack.failed_recipients);
        void this.runHttpSyncOnce(gen, token).catch(() => {});
      } catch (e) {
        if (this.isStale(gen)) return;
        const code = (e as { code?: string }).code ?? "send_failed";
        const msg = e instanceof Error ? e.message : String(e);
        this.handlers.onSendError?.(msgId, code, msg);
        this.handlers.onError?.(code, msg, false);
      }
    })();
    return true;
  }

  /** 主动退出服务端房间：必须等待服务端确认（left 或 HTTP 200），失败抛出错误不静默删除本地数据（P1-9） */
  async leave(timeoutMs = 8000): Promise<void> {
    const token = this.getToken();
    if (this.transport === "ws" && this.ws && this.status === "online") {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pendingLeave = null;
          reject(new Error("等待服务端退房确认超时"));
        }, timeoutMs);
        this.pendingLeave = { resolve, reject, timer };
        try {
          this.ws!.send(JSON.stringify({ type: "leave" }));
        } catch (e) {
          clearTimeout(timer);
          this.pendingLeave = null;
          reject(e instanceof Error ? e : new Error(String(e)));
        }
      });
      this.setToken("");
      this.disconnect();
      return;
    }

    if (!token) {
      throw new Error("当前未连接到房间节点，无法确认服务端退出；可选择「仅移除本机」");
    }

    try {
      await this.httpPost("/api/leave", {}, token, timeoutMs);
    } catch (e) {
      const code = (e as { code?: string }).code ?? "";
      // bad_token / not_member 说明服务端已无该成员记录，可视为已退出
      if (code !== "bad_token" && code !== "not_member") {
        throw e instanceof Error ? e : new Error(String(e));
      }
    }
    this.setToken("");
    this.disconnect();
  }
}
