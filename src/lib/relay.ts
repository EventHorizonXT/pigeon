// 中继客户端：连接自部署的 Cloudflare Workers 私人中继或经典 Rust pigeon-relay 服务端
// 安全模型：服务端不可信，仅转发已加密的密文块；身份 = PGP 指纹，登录 = PGP 私钥签名挑战
import { sha256 } from "@noble/hashes/sha2.js";
import { signDetachedB64 } from "./pgp";
import { normalizeRoomHttpUrl } from "./roomInvite";

export type RelayStatus = "disconnected" | "connecting" | "online";

export const FATAL_RELAY_ERROR_CODES = new Set(["bad_secret", "not_allowed", "bad_config"]);
export const TARGET_RELAY_ERROR_CODES = new Set(["target_not_allowed", "target_unknown_account"]);

export interface RelayErrorContext {
  op?: string;
  msgId?: string;
  target?: string;
  groupId?: string;
}

export interface PublishedBundleState {
  generation: number;
  hash: string;
}

function canonicalRelayJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalRelayJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalRelayJson(v)}`);
  return `{${entries.join(",")}}`;
}

function sha256HexSync(text: string): string {
  const bytes = sha256(new TextEncoder().encode(text));
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function parseBundleMeta(raw: string | null): { json: string; generation: number; hash: string } | null {
  if (!raw || !raw.trim()) return null;
  const trimmed = raw.trim();
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const generation =
      typeof parsed.gen === "number" && Number.isSafeInteger(parsed.gen) && parsed.gen >= 1
        ? parsed.gen
        : 1;
    const hash = sha256HexSync(canonicalRelayJson(parsed));
    return { json: trimmed, generation, hash };
  } catch {
    return null;
  }
}

export interface RelayHealthInfo {
  ok: boolean;
  kind: string;
  runtime?: string;
  protocol: number;
  serverName: string;
  requiresSecret: boolean;
  limits?: {
    maxBlocks: number;
    maxBlockBytes: number;
    maxGroupMembers: number;
  };
}

export type RelayBundlePublishResult =
  | { status: "confirmed"; generation: number; hash: string }
  | { status: "unsupported"; message: string }
  | { status: "error"; message: string };

export interface RelayHandlers {
  onStatus?: (status: RelayStatus, serverName?: string) => void;
  onMessage?: (from: string, groupId: string | null, msgId: string, blocks: string[], queueId?: number) => void;
  onGroupState?: (g: { groupId: string; name: string; creator: string; members: string[] }) => void;
  onPresence?: (online: string[]) => void;
  onSentAck?: (msgId: string, to: string, queued: boolean) => void;
  onError?: (code: string, message: string, fatal?: boolean, ctx?: RelayErrorContext) => void;
  onKey?: (fingerprint: string, publicKey: string | null, bundle?: string | null) => void;
  onBundlePublished?: (generation: number, hash: string) => void;
  onBundlePublishResult?: (result: RelayBundlePublishResult) => void;
}

export interface RelayIdentitySource {
  /** 经典 OpenPGP 公钥 armor（注册用，服务器用其验证挑战签名） */
  getPgpPublicKey: () => string | null;
  /** v2 密钥束（JSON 字符串，含 PQ 公钥；可选） */
  getBundle: () => string | null;
  getFingerprint: () => string | null;
  /** 是否已解锁（可签名） */
  canSign: () => boolean;
}

/** 最小 socket 接口，测试可注入替身 */
export interface WebSocketLike {
  send(data: string): void;
  close(): void;
  onopen: (() => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: (() => void) | null;
  onerror: (() => void) | null;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

/** 标准化中继地址：默认使用 wss://，非本机回环地址严禁明文 ws://（P1-06） */
export function normalizeRelayUrl(input: string, opts?: { allowInsecure?: boolean }): string {
  let s = input.trim();
  if (!s) throw new Error("请输入服务器地址");
  if (/^https:\/\//i.test(s)) s = "wss://" + s.slice(8);
  else if (/^http:\/\//i.test(s)) s = "ws://" + s.slice(7);
  else if (!/^wss?:\/\//i.test(s)) {
    const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(s);
    s = (isLocal ? "ws://" : "wss://") + s;
  }
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    throw new Error("服务器地址格式无效");
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
    throw new Error("中继地址必须使用 wss://（本机开发允许 ws://localhost）");
  }
  if (parsed.protocol === "ws:" && !isLoopbackHost(parsed.hostname) && !opts?.allowInsecure) {
    throw new Error("禁止向非本机中继使用明文 ws:// 传输凭据，请改用 wss://");
  }
  const pathname = parsed.pathname.replace(/\/+$/, "").replace(/\/(ws|health)$/i, "");
  return `${parsed.protocol}//${parsed.host}${pathname}`;
}

const defaultFetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

/** 探测指定 URL 是否为可用的密鸽私人中继（兼容 Cloudflare Workers 中继与经典 Rust pigeon-relay） */
export async function probeRelayEndpoint(
  urlInput: string,
  fetchImpl: typeof fetch = defaultFetch,
  opts?: { allowInsecure?: boolean; signal?: AbortSignal },
): Promise<RelayHealthInfo> {
  const base = normalizeRoomHttpUrl(urlInput, { allowInsecure: opts?.allowInsecure ?? false });
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const onExternalAbort = () => controller?.abort();
  if (opts?.signal) {
    if (opts.signal.aborted) throw new Error("探测已取消");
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
    const ct = (res.headers.get("content-type") ?? "").toLowerCase();
    if (ct && !ct.includes("application/json") && !ct.includes("+json")) {
      throw new Error(`中继返回了非 JSON 响应（${ct || "未知类型"}）`);
    }
    const trimmed = text.trim();
    if (!trimmed || trimmed.startsWith("<")) {
      throw new Error("中继返回了无效的空内容或 HTML 页面");
    }
    let data: Record<string, unknown>;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("invalid");
      }
      data = parsed as Record<string, unknown>;
    } catch {
      throw new Error("中继返回的 JSON 无法解析");
    }
    if (!res.ok || data.ok !== true) {
      const errObj = data.error as { code?: string; message?: string } | undefined;
      throw new Error(errObj?.message || errObj?.code || `中继不可用（HTTP ${res.status}）`);
    }
    if (data.kind === "pigeon-room") {
      throw new Error("该地址是「独立单房间」节点，请在「加入房间」中添加");
    }
    const serverName =
      typeof data.server_name === "string" && data.server_name.trim()
        ? data.server_name.trim()
        : typeof data.server === "string" && data.server.trim()
          ? data.server.trim()
          : "";
    if (!serverName && data.kind !== "pigeon-relay") {
      throw new Error("该地址不是有效的密鸽私人中继");
    }
    const rawLimits = data.limits as Record<string, unknown> | undefined;
    const limits =
      rawLimits &&
      typeof rawLimits.max_blocks === "number" &&
      typeof rawLimits.max_block_bytes === "number" &&
      typeof rawLimits.max_group_members === "number"
        ? {
            maxBlocks: rawLimits.max_blocks,
            maxBlockBytes: rawLimits.max_block_bytes,
            maxGroupMembers: rawLimits.max_group_members,
          }
        : undefined;
    return {
      ok: true,
      kind: typeof data.kind === "string" ? data.kind : "pigeon-relay",
      runtime: typeof data.runtime === "string" ? data.runtime : undefined,
      protocol: typeof data.protocol === "number" ? data.protocol : 1,
      serverName: serverName || "密鸽私人中继",
      requiresSecret: data.requires_secret === true,
      ...(limits ? { limits } : {}),
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (opts?.signal) opts.signal.removeEventListener("abort", onExternalAbort);
  }
}

type PendingAuth = "none" | "resume" | "auth" | "register";

export class RelayClient {
  private ws: WebSocketLike | null = null;
  private handlers: RelayHandlers;
  private identity: RelayIdentitySource;
  private getToken: () => string | null;
  private setToken: (t: string) => void;
  private getPublishedBundleState?: () => PublishedBundleState | null;
  private setPublishedBundleState?: (state: PublishedBundleState | null) => void;
  private socketFactory: (url: string) => WebSocketLike;
  private allowInsecure: boolean;
  private secret: string;
  private pendingAckIds = new Set<number>();
  private ackFlushTimer: ReturnType<typeof setTimeout> | null = null;
  private updateBundleUnsupported = false;
  private inFlightBundlePublish: PublishedBundleState | null = null;
  private lastSentBundleMeta: PublishedBundleState | null = null;

  url = "";
  status: RelayStatus = "disconnected";
  serverName = "";
  private nonce = "";
  private connGen = 0;
  private closedByUser = false;
  private fatalStopped = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingAuth: PendingAuth = "none";

  constructor(opts: {
    handlers: RelayHandlers;
    identity: RelayIdentitySource;
    getToken: () => string | null;
    setToken: (t: string) => void;
    getPublishedBundleState?: () => PublishedBundleState | null;
    setPublishedBundleState?: (state: PublishedBundleState | null) => void;
    secret?: string;
    socketFactory?: (url: string) => WebSocketLike;
    allowInsecure?: boolean;
  }) {
    this.handlers = opts.handlers;
    this.identity = opts.identity;
    this.getToken = opts.getToken;
    this.setToken = opts.setToken;
    this.getPublishedBundleState = opts.getPublishedBundleState;
    this.setPublishedBundleState = opts.setPublishedBundleState;
    this.secret = (opts.secret ?? "").trim();
    this.allowInsecure = Boolean(opts.allowInsecure);
    this.socketFactory = opts.socketFactory ?? ((u) => new WebSocket(u) as unknown as WebSocketLike);
  }

  setSecret(secret: string) {
    this.secret = secret.trim();
  }

  private setStatus(s: RelayStatus, serverName?: string) {
    this.status = s;
    if (serverName) this.serverName = serverName;
    this.handlers.onStatus?.(s, this.serverName);
  }

  connect(urlInput: string) {
    this.disconnectInternal();
    this.closedByUser = false;
    this.fatalStopped = false;
    this.reconnectAttempt = 0;
    this.url = normalizeRelayUrl(urlInput, { allowInsecure: this.allowInsecure });
    this.openSocket();
  }

  private openSocket() {
    if (this.closedByUser || this.fatalStopped) return;
    const gen = this.connGen;
    this.setStatus("connecting");
    let ws: WebSocketLike;
    try {
      ws = this.socketFactory(this.url + "/ws");
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;
    ws.onopen = () => {
      /* 等 hello */
    };
    ws.onmessage = (ev) => {
      if (this.connGen !== gen || this.ws !== ws) return;
      try {
        const frame = JSON.parse(String(ev.data));
        this.handleFrame(frame);
      } catch {
        /* 忽略无法解析的帧 */
      }
    };
    ws.onclose = () => {
      if (this.connGen !== gen || this.ws !== ws) return;
      this.ws = null;
      if (this.closedByUser || this.fatalStopped) {
        this.setStatus("disconnected");
      } else {
        this.scheduleReconnect();
      }
    };
    ws.onerror = () => {};
  }

  private scheduleReconnect() {
    if (this.closedByUser || this.fatalStopped) return;
    this.setStatus("connecting");
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    const delay = Math.min(30000, 1000 * 2 ** Math.min(this.reconnectAttempt, 5));
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      if (!this.closedByUser && !this.fatalStopped) this.openSocket();
    }, delay);
  }

  disconnect() {
    this.closedByUser = true;
    this.fatalStopped = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.reconnectAttempt = 0;
    this.disconnectInternal();
  }

  private disconnectInternal() {
    this.connGen += 1;
    this.pendingAuth = "none";
    this.inFlightBundlePublish = null;
    this.lastSentBundleMeta = null;
    this.updateBundleUnsupported = false;
    this.flushPendingAcks();
    if (this.ackFlushTimer) {
      clearTimeout(this.ackFlushTimer);
      this.ackFlushTimer = null;
    }
    this.pendingAckIds.clear();
    if (this.ws) {
      const w = this.ws;
      this.ws = null;
      w.onopen = null;
      w.onmessage = null;
      w.onclose = null;
      w.onerror = null;
      w.close();
    }
    if (this.status !== "disconnected") this.setStatus("disconnected");
  }

  private sendRaw(frame: Record<string, unknown>): boolean {
    if (!this.ws || this.status !== "online") return false;
    this.ws.send(JSON.stringify(frame));
    return true;
  }

  private handleFrame(frame: Record<string, unknown>) {
    const type = frame["type"] as string;
    switch (type) {
      case "hello": {
        this.pendingAuth = "none";
        this.inFlightBundlePublish = null;
        this.updateBundleUnsupported = false;
        this.serverName = (frame["server_name"] as string) ?? "";
        this.nonce = (frame["nonce"] as string) ?? "";
        this.tryAuth();
        break;
      }
      case "auth_ok":
      case "resume_ok": {
        this.pendingAuth = "none";
        this.reconnectAttempt = 0;
        const token = frame["token"] as string;
        if (token) this.setToken(token);
        const ackGen = typeof frame["bundle_gen"] === "number" ? frame["bundle_gen"] : null;
        const ackHash = typeof frame["bundle_hash"] === "string" && frame["bundle_hash"] ? frame["bundle_hash"] : null;
        if (ackGen !== null && ackHash) {
          this.setPublishedBundleState?.({ generation: ackGen, hash: ackHash });
          this.handlers.onBundlePublished?.(ackGen, ackHash);
        }
        this.setStatus("online", this.serverName);
        this.publishBundleIfNeeded();
        break;
      }
      case "register_ok": {
        this.pendingAuth = "none";
        this.reconnectAttempt = 0;
        const token = frame["token"] as string;
        if (token) this.setToken(token);
        const ackGen = typeof frame["bundle_gen"] === "number" ? frame["bundle_gen"] : null;
        const ackHash = typeof frame["bundle_hash"] === "string" && frame["bundle_hash"] ? frame["bundle_hash"] : null;
        if (ackGen !== null && ackHash) {
          this.setPublishedBundleState?.({ generation: ackGen, hash: ackHash });
          this.handlers.onBundlePublished?.(ackGen, ackHash);
        } else if (this.lastSentBundleMeta) {
          this.setPublishedBundleState?.(this.lastSentBundleMeta);
          this.handlers.onBundlePublished?.(this.lastSentBundleMeta.generation, this.lastSentBundleMeta.hash);
        }
        this.setStatus("online", this.serverName);
        break;
      }
      case "bundle_ok": {
        const expected = this.inFlightBundlePublish;
        this.inFlightBundlePublish = null;
        const rawGen = frame["generation"];
        const rawHash = frame["hash"];
        const validGen =
          typeof rawGen === "number" &&
          Number.isSafeInteger(rawGen) &&
          rawGen >= 1 &&
          rawGen <= 0xffff_ffff;
        const validHash = typeof rawHash === "string" && rawHash.length > 0;
        if (!validGen || !validHash || !expected) {
          this.handlers.onBundlePublishResult?.({
            status: "error",
            message: "服务端返回的 bundle_ok 确认不完整，密钥束同步未确认",
          });
          break;
        }
        const hash = rawHash;
        if (rawGen !== expected.generation || hash !== expected.hash) {
          this.handlers.onBundlePublishResult?.({
            status: "error",
            message: "服务端返回的密钥束代次或摘要与当前提交不一致，同步未确认",
          });
          break;
        }
        this.setPublishedBundleState?.({ generation: rawGen, hash });
        this.handlers.onBundlePublished?.(rawGen, hash);
        this.handlers.onBundlePublishResult?.({ status: "confirmed", generation: rawGen, hash });
        break;
      }
      case "message": {
        const rawQueueId = frame["queue_id"];
        const queueId = typeof rawQueueId === "number" && Number.isInteger(rawQueueId) ? rawQueueId : undefined;
        this.handlers.onMessage?.(
          frame["from"] as string,
          (frame["group_id"] as string | null) ?? null,
          frame["msg_id"] as string,
          (frame["blocks"] as string[]) ?? [],
          queueId,
        );
        break;
      }
      case "group_state": {
        this.handlers.onGroupState?.({
          groupId: frame["group_id"] as string,
          name: frame["name"] as string,
          creator: frame["creator"] as string,
          members: (frame["members"] as string[]) ?? [],
        });
        break;
      }
      case "presence": {
        this.handlers.onPresence?.((frame["online"] as string[]) ?? []);
        break;
      }
      case "sent_ack": {
        this.handlers.onSentAck?.(
          frame["msg_id"] as string,
          frame["to"] as string,
          frame["queued"] as boolean,
        );
        break;
      }
      case "key": {
        const fpr = String(frame["fingerprint"] ?? "").trim().toLowerCase();
        const publicKey = (frame["public_key"] as string | null) ?? null;
        const bundle = typeof frame["bundle"] === "string" && frame["bundle"].trim() ? frame["bundle"].trim() : null;
        // P1-15: 优先返回包含抗量子公钥的 bundle，避免按指纹添加时静默降级为纯 PGP
        this.keyWaiters.get(fpr)?.(bundle ?? publicKey);
        this.handlers.onKey?.(fpr, publicKey, bundle);
        break;
      }
      case "error": {
        const code = String(frame["code"] ?? "");
        const message = (frame["message"] as string) ?? "";
        const ctx: RelayErrorContext = {
          ...(typeof frame["op"] === "string" ? { op: frame["op"] } : {}),
          ...(typeof frame["msg_id"] === "string" ? { msgId: frame["msg_id"] } : {}),
          ...(typeof frame["target"] === "string" ? { target: frame["target"] } : {}),
          ...(typeof frame["group_id"] === "string" ? { groupId: frame["group_id"] } : {}),
        };
        const hasCtx = Object.keys(ctx).length > 0;
        if (typeof frame["nonce"] === "string" && frame["nonce"]) {
          this.nonce = frame["nonce"];
        }
        if (TARGET_RELAY_ERROR_CODES.has(code)) {
          this.handlers.onError?.(code, message, false, hasCtx ? ctx : undefined);
          return;
        }
        if (code === "bad_frame" && (/update_bundle/i.test(message) || ctx.op === "update_bundle")) {
          // 兼容尚未支持 update_bundle 的旧中继，记录不支持状态并通知上层，不中断在线连接
          this.updateBundleUnsupported = true;
          this.inFlightBundlePublish = null;
          this.handlers.onBundlePublishResult?.({
            status: "unsupported",
            message: message || "中继服务端不支持 update_bundle",
          });
          return;
        }
        if (ctx.op === "update_bundle" || code === "bad_bundle") {
          const hadInFlight = Boolean(this.inFlightBundlePublish);
          this.inFlightBundlePublish = null;
          if (hadInFlight) {
            this.handlers.onBundlePublishResult?.({ status: "error", message: message || code });
          }
        }
        if (FATAL_RELAY_ERROR_CODES.has(code)) {
          this.fatalStopped = true;
          this.closedByUser = true;
          if (this.reconnectTimer) {
            clearTimeout(this.reconnectTimer);
            this.reconnectTimer = null;
          }
          this.reconnectAttempt = 0;
          this.disconnectInternal();
          this.handlers.onError?.(code, message, true, hasCtx ? ctx : undefined);
          return;
        }
        if (code === "bad_token") {
          // 令牌失效：清掉后走完整注册/认证
          this.pendingAuth = "none";
          this.setToken("");
          this.tryAuth();
          return;
        }
        if (code === "unknown_account" && this.pendingAuth === "auth") {
          // 仅在主动握手 auth 期间未注册时自动转入 register；绝不把联系人错误误判为自己未注册
          this.pendingAuth = "none";
          this.sendAuthFrame(true);
          return;
        }
        if (code === "not_authed") {
          this.pendingAuth = "none";
          this.tryAuth();
          return;
        }
        this.handlers.onError?.(code, message, false, hasCtx ? ctx : undefined);
        break;
      }
      default:
        break;
    }
  }

  private tryAuth() {
    if (!this.identity.getFingerprint() || !this.identity.canSign()) {
      this.fatalStopped = true;
      this.closedByUser = true;
      this.handlers.onError?.("locked", "私钥未解锁，无法连接服务器", true);
      this.disconnect();
      return;
    }
    const token = this.getToken();
    if (token) {
      this.pendingAuth = "resume";
      this.ws?.send(JSON.stringify({ type: "resume", token }));
      return;
    }
    // 无令牌：先尝试认证（未注册会被服务端引导到注册）
    this.sendAuthFrame(false);
  }

  private sendAuthFrame(register: boolean) {
    const fpr = this.identity.getFingerprint();
    const socket = this.ws;
    const gen = this.connGen;
    const nonce = this.nonce;
    if (!fpr || !socket || !this.identity.canSign()) return;
    const kind = register ? "pigeon-register" : "pigeon-auth";
    // 签名是异步的：严格绑定连接代次与 socket 实例，避免 disconnect / 重连后旧异步签名写入新连接
    void (async () => {
      try {
        const data = new TextEncoder().encode(`${kind}:${fpr}:${nonce}`);
        const sig = await signDetachedB64(data);
        if (this.connGen !== gen || this.ws !== socket || this.closedByUser || this.fatalStopped) {
          return;
        }
        this.pendingAuth = register ? "register" : "auth";
        const bundleRaw = this.identity.getBundle();
        const bundleMeta = parseBundleMeta(bundleRaw);
        this.lastSentBundleMeta = bundleMeta
          ? { generation: bundleMeta.generation, hash: bundleMeta.hash }
          : null;
        if (register) {
          const pgpPublicKey = this.identity.getPgpPublicKey();
          if (!pgpPublicKey) {
            this.handlers.onError?.("internal", "缺少公钥，无法注册", false);
            return;
          }
          socket.send(
            JSON.stringify({
              type: "register",
              fingerprint: fpr,
              public_key: pgpPublicKey,
              bundle: bundleRaw,
              sig_b64: sig,
              ...(this.secret ? { secret: this.secret } : {}),
            }),
          );
        } else {
          socket.send(
            JSON.stringify({
              type: "auth",
              fingerprint: fpr,
              sig_b64: sig,
              ...(bundleRaw ? { bundle: bundleRaw } : {}),
            }),
          );
        }
      } catch (e) {
        if (this.connGen !== gen || this.ws !== socket || this.closedByUser || this.fatalStopped) {
          return;
        }
        this.handlers.onError?.("internal", String(e).replace(/^Error:\s*/, ""), false);
      }
    })();
  }

  // ---------- 认证后的操作 ----------

  private flushPendingAcks(): boolean {
    if (this.ackFlushTimer) {
      clearTimeout(this.ackFlushTimer);
      this.ackFlushTimer = null;
    }
    if (this.pendingAckIds.size === 0) return true;
    const batch = [...this.pendingAckIds];
    this.pendingAckIds.clear();
    return this.sendRaw({ type: "ack", ids: batch });
  }

  /** 批量合并显式确认离线/在线队列消息已持久化落库（P0-11, NEW-P1-01） */
  ack(ids: number[]): boolean {
    if (!ids.length) return true;
    if (!this.ws || this.status !== "online") return false;
    for (const id of ids) {
      if (Number.isInteger(id)) this.pendingAckIds.add(id);
    }
    if (this.pendingAckIds.size >= 32) {
      return this.flushPendingAcks();
    }
    if (!this.ackFlushTimer) {
      this.ackFlushTimer = setTimeout(() => {
        this.flushPendingAcks();
      }, 25);
    }
    return true;
  }

  /** 提交密钥束更新并返回精确提交状态（仅收到 bundle_ok 后才视作远端已确认同步） */
  publishBundleWithStatus(force = false): {
    status: "sent" | "up_to_date" | "unsupported" | "offline";
    generation?: number;
    hash?: string;
  } {
    if (!this.ws || this.status !== "online") return { status: "offline" };
    if (this.updateBundleUnsupported) return { status: "unsupported" };
    const meta = parseBundleMeta(this.identity.getBundle());
    if (!meta) return { status: "offline" };
    const published = this.getPublishedBundleState?.() ?? null;
    if (
      !force &&
      published &&
      published.generation === meta.generation &&
      published.hash === meta.hash
    ) {
      return { status: "up_to_date", generation: meta.generation, hash: meta.hash };
    }
    if (
      !force &&
      this.inFlightBundlePublish &&
      this.inFlightBundlePublish.generation === meta.generation &&
      this.inFlightBundlePublish.hash === meta.hash
    ) {
      return { status: "sent", generation: meta.generation, hash: meta.hash };
    }
    this.inFlightBundlePublish = { generation: meta.generation, hash: meta.hash };
    const sent = this.sendRaw({ type: "update_bundle", bundle: meta.json });
    if (!sent) {
      this.inFlightBundlePublish = null;
      return { status: "offline" };
    }
    return { status: "sent", generation: meta.generation, hash: meta.hash };
  }

  /** 若当前密钥束代次或摘要与该中继最近已确认发布版本不一致，则发送认证后的 update_bundle 刷新 */
  publishBundleIfNeeded(force = false): boolean {
    return this.publishBundleWithStatus(force).status === "sent";
  }

  /** 发送密文块；返回是否已提交（未在线返回 false） */
  send(to: string, msgId: string, blocks: string[]): boolean {
    return this.sendRaw({ type: "send", to, msg_id: msgId, blocks });
  }

  groupCreate(name: string, members: string[]): boolean {
    return this.sendRaw({ type: "group_create", name, members });
  }

  groupAdd(groupId: string, fpr: string): boolean {
    return this.sendRaw({ type: "group_add", group_id: groupId, fpr });
  }

  groupLeave(groupId: string): boolean {
    return this.sendRaw({ type: "group_leave", group_id: groupId });
  }

  presence(fprs: string[]): boolean {
    return this.sendRaw({ type: "presence", fprs });
  }

  keyLookup(fingerprint: string): boolean {
    return this.sendRaw({ type: "key_lookup", fingerprint });
  }

  /** 一次性查询公钥（Promise 化，超时返回 null） */
  keyLookupOnce(fingerprint: string, timeoutMs = 5000): Promise<string | null> {
    return new Promise((resolve) => {
      const norm = fingerprint.trim().toLowerCase();
      let done = false;
      const finish = (pk: string | null) => {
        if (done) return;
        done = true;
        this.keyWaiters.delete(norm);
        resolve(pk);
      };
      this.keyWaiters.set(norm, finish);
      if (!this.keyLookup(norm)) finish(null);
      setTimeout(() => finish(null), timeoutMs);
    });
  }

  private keyWaiters = new Map<string, (pk: string | null) => void>();
}
