// 中继客户端：连接自部署的 Cloudflare Workers 私人中继或经典 Rust pigeon-relay 服务端
// 安全模型：服务端不可信，仅转发已加密的密文块；身份 = PGP 指纹，登录 = PGP 私钥签名挑战
import { sha256 } from "@noble/hashes/sha2.js";
import { isValidDeviceId } from "./deviceSync";
import { normalizeServerTimestampMs } from "./messageOrdering";
import { signDetachedB64 } from "./pgp";
import { normalizeRoomHttpUrl } from "./roomInvite";
import type { PushWebhookKind, RelayBlobBypassInfo, RelayDeviceInfo, RelayQueueStats } from "./types";

export type RelayStatus = "disconnected" | "connecting" | "online";

export const FATAL_RELAY_ERROR_CODES = new Set([
  "bad_secret",
  "not_allowed",
  "bad_config",
  "device_revoked",
  "too_many_devices",
]);
export const TARGET_RELAY_ERROR_CODES = new Set(["target_not_allowed", "target_unknown_account"]);

export interface RelayErrorContext {
  op?: string;
  reqId?: string;
  msgId?: string;
  target?: string;
  targetDeviceId?: string;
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

function computeLocalBundleEffectiveHash(parsed: Record<string, unknown>): string {
  const effective: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (k === "sigs" || k === "pgpSig" || k === "createdAt") continue;
    if (k === "pgp" && typeof v === "string") {
      effective[k] = v.replace(/\r\n/g, "\n").trim();
    } else if (k === "pgpFpr" && typeof v === "string") {
      effective[k] = v.replace(/[\s:-]+/g, "").toLowerCase();
    } else if ((k === "certs" || k === "revocations") && Array.isArray(v)) {
      effective[k] = [...new Set(v.map((item) => canonicalRelayJson(item)))].sort();
    } else {
      effective[k] = v;
    }
  }
  if (!("kemPrevPk" in effective)) effective.kemPrevPk = null;
  if (!("xPrevPk" in effective)) effective.xPrevPk = null;
  return sha256HexSync(canonicalRelayJson(effective));
}

function parseBundleMeta(
  raw: string | null,
): { json: string; generation: number; hash: string; effectiveHash: string } | null {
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
    const effectiveHash = computeLocalBundleEffectiveHash(parsed);
    return { json: trimmed, generation, hash, effectiveHash };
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
  directoryEnabled?: boolean;
  deviceSyncEnabled?: boolean;
  pushWakeupEnabled?: boolean;
  blobBypassEnabled?: boolean;
  blobMaxBytes?: number;
  limits?: {
    maxBlocks: number;
    maxBlockBytes: number;
    maxGroupMembers: number;
    queueMax?: number;
    maxQueueBytesPerRecipient?: number;
  };
}

export interface RelayDirectoryMember {
  fingerprint: string;
  displayName: string;
  hasBundle: boolean;
  online: boolean;
}

export interface RelayDirectoryResult {
  enabled: boolean;
  members: RelayDirectoryMember[];
  total: number;
  hasMore: boolean;
  rawCount?: number;
  unsupported?: boolean;
}

function extractRejectedFrameType(message: string): string | null {
  const m1 = message.match(/unknown variant\s+`([a-z0-9_]+)`/i);
  if (m1) return m1[1].toLowerCase();
  const m2 = message.match(/未知帧类型[:：]\s*([a-z0-9_]+)/i);
  if (m2) return m2[1].toLowerCase();
  const m3 = message.match(/unknown(?:\s+frame)?(?:\s+type)?[:：]\s*`?([a-z0-9_]+)`?/i);
  if (m3) return m3[1].toLowerCase();
  const m4 = message.match(/unsupported(?:\s+frame|\s+type)?[:：]?\s*`?([a-z0-9_]+)`?/i);
  if (m4) return m4[1].toLowerCase();
  return null;
}

export interface RelayVisibilityUpdateResult {
  ok: boolean;
  discoverable?: boolean;
  unsupported?: boolean;
  error?: string;
}

export interface RelayDeviceListResult {
  devices: RelayDeviceInfo[];
  unsupported?: boolean;
}

export interface RelayDeviceOpResult {
  ok: boolean;
  op: "device_rename" | "device_revoke";
  deviceId: string;
  deviceName?: string;
  deviceCount?: number;
  unsupported?: boolean;
  protocolError?: boolean;
  error?: string;
}

export interface RelayPushWebhookResult {
  ok: boolean;
  enabled?: boolean;
  kind?: PushWebhookKind;
  unsupported?: boolean;
  error?: string;
}

export type RelayKeyLookupResult =
  | { status: "found"; publicKey: string | null; bundle: string | null; material: string }
  | { status: "not_found" }
  | { status: "timeout" }
  | { status: "rate_limited" }
  | { status: "offline" };

export type RelayBundlePublishResult =
  | { status: "confirmed"; generation: number; hash: string }
  | { status: "unsupported"; message: string }
  | { status: "error"; message: string };

export interface RelayHandlers {
  onStatus?: (status: RelayStatus, serverName?: string) => void;
  onMessage?: (
    from: string,
    groupId: string | null,
    msgId: string,
    blocks: string[],
    queueId?: number,
    queuedAt?: number,
  ) => void;
  onGroupState?: (g: { groupId: string; name: string; creator: string; members: string[] }) => void;
  onPresence?: (online: string[]) => void;
  onSentAck?: (msgId: string, to: string, queued: boolean) => void;
  onDelivered?: (msgId: string, to: string) => void;
  onError?: (code: string, message: string, fatal?: boolean, ctx?: RelayErrorContext) => void;
  onKey?: (fingerprint: string, publicKey: string | null, bundle?: string | null, handledByWaiter?: boolean) => void;
  onBundlePublished?: (generation: number, hash: string) => void;
  onBundlePublishResult?: (result: RelayBundlePublishResult) => void;
  onStaleBundleDetected?: (localGen: number, serverGen: number) => void;
  onVisibilityState?: (discoverable: boolean | null, directoryEnabled: boolean | null) => void;
  onDeviceSyncState?: (info: { enabled: boolean; deviceId: string | null; deviceCount: number }) => void;
  onDevicesChanged?: (deviceCount: number) => void;
  onPushWakeupState?: (info: { supported: boolean; enabled: boolean; kind?: PushWebhookKind }) => void;
  onBlobBypassState?: (info: RelayBlobBypassInfo) => void;
  onQueueStats?: (stats: RelayQueueStats) => void;
  onSyncMessage?: (fromDeviceId: string, msgId: string, blocks: string[], queueId?: number) => void | Promise<void>;
  onSyncAck?: (msgId: string, delivered: number, queued: number) => void;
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
            ...(typeof rawLimits.queue_max === "number" && Number.isFinite(rawLimits.queue_max)
              ? { queueMax: rawLimits.queue_max }
              : {}),
            ...(typeof rawLimits.max_queue_bytes_per_recipient === "number" &&
            Number.isFinite(rawLimits.max_queue_bytes_per_recipient)
              ? { maxQueueBytesPerRecipient: rawLimits.max_queue_bytes_per_recipient }
              : {}),
          }
        : undefined;
    return {
      ok: true,
      kind: typeof data.kind === "string" ? data.kind : "pigeon-relay",
      runtime: typeof data.runtime === "string" ? data.runtime : undefined,
      protocol: typeof data.protocol === "number" ? data.protocol : 1,
      serverName: serverName || "密鸽私人中继",
      requiresSecret: data.requires_secret === true,
      ...(typeof data.directory_enabled === "boolean" ? { directoryEnabled: data.directory_enabled } : {}),
      ...(typeof data.device_sync_enabled === "boolean" ? { deviceSyncEnabled: data.device_sync_enabled } : {}),
      ...(typeof data.push_wakeup_enabled === "boolean" ? { pushWakeupEnabled: data.push_wakeup_enabled } : {}),
      ...(typeof data.blob_bypass_enabled === "boolean" ? { blobBypassEnabled: data.blob_bypass_enabled } : {}),
      ...(typeof data.blob_max_bytes === "number" && Number.isFinite(data.blob_max_bytes) ? { blobMaxBytes: data.blob_max_bytes } : {}),
      ...(limits ? { limits } : {}),
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (opts?.signal) opts.signal.removeEventListener("abort", onExternalAbort);
  }
}

const MAX_PUSH_WEBHOOK_URL_LEN = 512;

function isDisallowedPushIpv4(a: number, b: number, c: number, d: number): boolean {
  if (
    !Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c) || !Number.isInteger(d) ||
    a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255
  ) {
    return true;
  }
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function parsePushIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    nums.push(Number(part));
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parsePushIpv6(raw: string): number[] | null {
  let host = raw.toLowerCase();
  if (host.includes("%")) return null;
  const lastColon = host.lastIndexOf(":");
  if (lastColon >= 0 && host.slice(lastColon + 1).includes(".")) {
    const ipv4 = parsePushIpv4(host.slice(lastColon + 1));
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const dbl = host.split("::");
  if (dbl.length > 2) return null;
  const left = dbl[0] ? dbl[0].split(":") : [];
  const right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
  if (dbl.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = dbl.length === 2 ? [...left, ...Array<string>(missing).fill("0"), ...right] : left;
  if (full.length !== 8) return null;
  const out: number[] = [];
  for (const seg of full) {
    if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
    out.push(Number.parseInt(seg, 16));
  }
  return out;
}

function isDisallowedPushHost(rawHostname: string): boolean {
  const unwrapped = rawHostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!unwrapped) return true;
  if (
    unwrapped === "localhost" ||
    unwrapped.endsWith(".localhost") ||
    unwrapped.endsWith(".local") ||
    unwrapped.endsWith(".internal")
  ) {
    return true;
  }
  if (unwrapped.includes(":")) {
    const h = parsePushIpv6(unwrapped);
    if (!h) return true;
    if (h.every((x) => x === 0)) return true;
    if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return true;
    const first = h[0];
    if ((first & 0xfe00) === 0xfc00) return true;
    if ((first & 0xffc0) === 0xfe80 || (first & 0xffc0) === 0xfec0) return true;
    if ((first & 0xff00) === 0xff00) return true;
    if (first === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
    if (first === 0x0064 && h[1] === 0xff9b) return true;
    if (first === 0x2002) return true;
    if (first === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0db8)) return true;
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && (h[5] === 0xffff || h[5] === 0)) {
      return true;
    }
    return false;
  }
  if (/^\d+$/.test(unwrapped) || /^0x[0-9a-f]+$/i.test(unwrapped)) return true;
  const ipv4 = parsePushIpv4(unwrapped);
  if (ipv4) return isDisallowedPushIpv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  if (/^[0-9.]+$/.test(unwrapped)) return true;
  return !unwrapped.includes(".") || !/^[a-z0-9.-]{1,253}$/.test(unwrapped);
}

/** 前端侧与中继严格对齐的零明文推送 Webhook URL 校验（拒绝内网/回环/链路本地/元数据/IPv6 过渡地址与凭据） */
export function validatePushWebhookUrlClient(
  rawUrl: string,
): { ok: true; normalizedUrl: string } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { ok: false, error: "推送地址不能为空" };
  if (trimmed.length > MAX_PUSH_WEBHOOK_URL_LEN) {
    return { ok: false, error: `推送地址长度不能超过 ${MAX_PUSH_WEBHOOK_URL_LEN} 字符` };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    return { ok: false, error: "推送地址包含非法空白或控制字符" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "推送地址格式无效" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "推送地址仅允许使用 https://" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, error: "推送地址不允许包含用户名或密码" };
  }
  if (isDisallowedPushHost(parsed.hostname)) {
    return { ok: false, error: "推送地址禁止指向回环、内网、链路本地或保留地址" };
  }
  if (parsed.hash) parsed.hash = "";
  return { ok: true, normalizedUrl: parsed.toString() };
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
  private getDesiredDiscoverable?: () => boolean | undefined;
  private getDeviceInfo?: () => { deviceId: string; deviceName: string } | null;
  private socketFactory: (url: string) => WebSocketLike;
  private allowInsecure: boolean;
  private secret: string;
  private pendingAckIds = new Set<number>();
  private ackFlushTimer: ReturnType<typeof setTimeout> | null = null;
  private updateBundleUnsupported = false;
  private inFlightBundlePublish: PublishedBundleState | null = null;
  private lastSentBundleMeta: { generation: number; hash: string; effectiveHash: string } | null = null;
  private confirmedMaterialState: { generation: number; hash: string; effectiveHash: string } | null = null;
  private dirReqSeq = 0;
  private devReqSeq = 0;
  private visibilityWaiters: Array<{
    connGen: number;
    expected: boolean;
    resolve: (res: RelayVisibilityUpdateResult) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  private directoryWaiters = new Map<
    string,
    {
      connGen: number;
      resolve: (res: RelayDirectoryResult) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
      cleanup?: () => void;
    }
  >();
  private deviceListWaiters = new Map<
    string,
    {
      connGen: number;
      resolve: (res: RelayDeviceListResult) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
      cleanup?: () => void;
    }
  >();
  private deviceOpWaiters = new Map<
    string,
    {
      connGen: number;
      op: "device_rename" | "device_revoke";
      deviceId: string;
      resolve: (res: RelayDeviceOpResult) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  private pushWebhookWaiters = new Map<
    string,
    {
      connGen: number;
      resolve: (res: RelayPushWebhookResult) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  private queueStatsWaiters = new Map<
    string,
    {
      connGen: number;
      resolve: (res: RelayQueueStats | null) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();

  url = "";
  status: RelayStatus = "disconnected";
  serverName = "";
  deviceSyncEnabled = false;
  pushWakeupEnabled = false;
  blobBypassEnabled = false;
  blobMaxBytes = 0;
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
    getDesiredDiscoverable?: () => boolean | undefined;
    getDeviceInfo?: () => { deviceId: string; deviceName: string } | null;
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
    this.getDesiredDiscoverable = opts.getDesiredDiscoverable;
    this.getDeviceInfo = opts.getDeviceInfo;
    this.secret = (opts.secret ?? "").trim();
    this.allowInsecure = Boolean(opts.allowInsecure);
    this.socketFactory = opts.socketFactory ?? ((u) => new WebSocket(u) as unknown as WebSocketLike);
  }

  private desiredDiscoverable(): boolean | undefined {
    return this.getDesiredDiscoverable ? this.getDesiredDiscoverable() : undefined;
  }

  setSecret(secret: string) {
    this.secret = secret.trim();
  }

  /** 当前 WebSocket 连接代次（每次断连/关闭单调递增，供上层严格隔离在途重放与 ACK） */
  getConnectionGen(): number {
    return this.connGen;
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
      this.connGen += 1;
      this.resetTransportWaiters("连接已断开");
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

  private resetTransportWaiters(reason: string) {
    this.pendingAuth = "none";
    this.inFlightBundlePublish = null;
    this.lastSentBundleMeta = null;
    this.updateBundleUnsupported = false;
    if (this.ackFlushTimer) {
      clearTimeout(this.ackFlushTimer);
      this.ackFlushTimer = null;
    }
    this.pendingAckIds.clear();
    const pendingVis = this.visibilityWaiters.splice(0);
    for (const w of pendingVis) {
      clearTimeout(w.timer);
      w.resolve({ ok: false, error: reason });
    }
    const pendingDirs = [...this.directoryWaiters.values()];
    this.directoryWaiters.clear();
    for (const w of pendingDirs) {
      clearTimeout(w.timer);
      w.cleanup?.();
      w.reject(new Error(reason));
    }
    const pendingDevLists = [...this.deviceListWaiters.values()];
    this.deviceListWaiters.clear();
    for (const w of pendingDevLists) {
      clearTimeout(w.timer);
      w.cleanup?.();
      w.reject(new Error(reason));
    }
    const pendingDevOps = [...this.deviceOpWaiters.values()];
    this.deviceOpWaiters.clear();
    for (const w of pendingDevOps) {
      clearTimeout(w.timer);
      w.resolve({ ok: false, op: w.op, deviceId: w.deviceId, error: reason });
    }
    const pendingPush = [...this.pushWebhookWaiters.values()];
    this.pushWebhookWaiters.clear();
    for (const w of pendingPush) {
      clearTimeout(w.timer);
      w.resolve({ ok: false, error: reason });
    }
    const pendingQs = [...this.queueStatsWaiters.values()];
    this.queueStatsWaiters.clear();
    for (const w of pendingQs) {
      clearTimeout(w.timer);
      w.resolve(null);
    }
    const pendingKeySets = [...this.keyWaiters.values()];
    this.keyWaiters.clear();
    for (const waiters of pendingKeySets) {
      for (const entry of [...waiters]) {
        entry.finish({ status: "offline" });
      }
    }
    if (this.keyLookupQueueTimer) {
      clearTimeout(this.keyLookupQueueTimer);
      this.keyLookupQueueTimer = null;
    }
    const queuedLookups = this.keyLookupQueue.splice(0);
    for (const q of queuedLookups) {
      for (const w of q.waiters) {
        w.resolve({ status: "offline" });
      }
    }
    this.keyLookupDispatchTimes.length = 0;
    this.keyLookupBlockedUntil = 0;
    this.deviceSyncEnabled = false;
    this.pushWakeupEnabled = false;
    this.blobBypassEnabled = false;
    this.blobMaxBytes = 0;
  }

  private disconnectInternal() {
    this.connGen += 1;
    this.flushPendingAcks();
    this.resetTransportWaiters("连接已断开");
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
          // R2-P0-01: 若服务端在本次刚带 bundle 登录时接受了同代次等价重签并保留原序列化，在客户端内部记录已确认的无签名有效材料摘要，避免触发冗余 update_bundle
          if (this.lastSentBundleMeta && this.lastSentBundleMeta.generation === ackGen) {
            this.confirmedMaterialState = {
              generation: ackGen,
              hash: ackHash,
              effectiveHash: this.lastSentBundleMeta.effectiveHash,
            };
          } else if (
            this.confirmedMaterialState &&
            (this.confirmedMaterialState.generation !== ackGen || this.confirmedMaterialState.hash !== ackHash)
          ) {
            this.confirmedMaterialState = null;
          }
          this.setPublishedBundleState?.({ generation: ackGen, hash: ackHash });
          this.handlers.onBundlePublished?.(ackGen, ackHash);
        }
        const disc = typeof frame["discoverable"] === "boolean" ? frame["discoverable"] : null;
        const dirEnabled = typeof frame["directory_enabled"] === "boolean" ? frame["directory_enabled"] : null;
        this.handlers.onVisibilityState?.(disc, dirEnabled);
        const syncEnabled = frame["device_sync_enabled"] === true;
        const ackDevId = typeof frame["device_id"] === "string" && frame["device_id"] ? frame["device_id"] : null;
        const ackDevCount =
          typeof frame["device_count"] === "number" && Number.isSafeInteger(frame["device_count"]) && frame["device_count"] >= 0
            ? frame["device_count"]
            : 0;
        this.deviceSyncEnabled = syncEnabled;
        this.handlers.onDeviceSyncState?.({ enabled: syncEnabled, deviceId: ackDevId, deviceCount: ackDevCount });
        const pushSupported = frame["push_wakeup_enabled"] === true;
        const pushEnabled = frame["push_enabled"] === true;
        const rawPushKind = frame["push_kind"];
        const pushKind: PushWebhookKind | undefined =
          rawPushKind === "bark" || rawPushKind === "ntfy" || rawPushKind === "unifiedpush" || rawPushKind === "webhook"
            ? rawPushKind
            : undefined;
        this.pushWakeupEnabled = pushSupported;
        this.handlers.onPushWakeupState?.({
          supported: pushSupported,
          enabled: pushEnabled,
          ...(pushKind ? { kind: pushKind } : {}),
        });
        this.applyBlobAndQueueState(frame);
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
          if (this.lastSentBundleMeta && this.lastSentBundleMeta.generation === ackGen) {
            this.confirmedMaterialState = {
              generation: ackGen,
              hash: ackHash,
              effectiveHash: this.lastSentBundleMeta.effectiveHash,
            };
          } else {
            this.confirmedMaterialState = null;
          }
          this.setPublishedBundleState?.({ generation: ackGen, hash: ackHash });
          this.handlers.onBundlePublished?.(ackGen, ackHash);
          const localMeta = parseBundleMeta(this.identity.getBundle());
          if (localMeta && localMeta.generation < ackGen) {
            this.handlers.onStaleBundleDetected?.(localMeta.generation, ackGen);
          }
        } else if (this.lastSentBundleMeta) {
          this.confirmedMaterialState = {
            generation: this.lastSentBundleMeta.generation,
            hash: this.lastSentBundleMeta.hash,
            effectiveHash: this.lastSentBundleMeta.effectiveHash,
          };
          this.setPublishedBundleState?.({
            generation: this.lastSentBundleMeta.generation,
            hash: this.lastSentBundleMeta.hash,
          });
          this.handlers.onBundlePublished?.(this.lastSentBundleMeta.generation, this.lastSentBundleMeta.hash);
        }
        const disc = typeof frame["discoverable"] === "boolean" ? frame["discoverable"] : null;
        const dirEnabled = typeof frame["directory_enabled"] === "boolean" ? frame["directory_enabled"] : null;
        this.handlers.onVisibilityState?.(disc, dirEnabled);
        const syncEnabled = frame["device_sync_enabled"] === true;
        const ackDevId = typeof frame["device_id"] === "string" && frame["device_id"] ? frame["device_id"] : null;
        const ackDevCount =
          typeof frame["device_count"] === "number" && Number.isSafeInteger(frame["device_count"]) && frame["device_count"] >= 0
            ? frame["device_count"]
            : 0;
        this.deviceSyncEnabled = syncEnabled;
        this.handlers.onDeviceSyncState?.({ enabled: syncEnabled, deviceId: ackDevId, deviceCount: ackDevCount });
        const regPushSupported = frame["push_wakeup_enabled"] === true;
        const regPushEnabled = frame["push_enabled"] === true;
        const rawRegPushKind = frame["push_kind"];
        const regPushKind: PushWebhookKind | undefined =
          rawRegPushKind === "bark" || rawRegPushKind === "ntfy" || rawRegPushKind === "unifiedpush" || rawRegPushKind === "webhook"
            ? rawRegPushKind
            : undefined;
        this.pushWakeupEnabled = regPushSupported;
        this.handlers.onPushWakeupState?.({
          supported: regPushSupported,
          enabled: regPushEnabled,
          ...(regPushKind ? { kind: regPushKind } : {}),
        });
        this.applyBlobAndQueueState(frame);
        this.setStatus("online", this.serverName);
        break;
      }
      case "devices_changed": {
        const count =
          typeof frame["device_count"] === "number" && Number.isSafeInteger(frame["device_count"]) && frame["device_count"] >= 0
            ? frame["device_count"]
            : -1;
        if (count >= 0) this.handlers.onDevicesChanged?.(count);
        break;
      }
      case "devices": {
        const reqId = typeof frame["req_id"] === "string" ? frame["req_id"] : "";
        if (!reqId) break;
        const waiter = this.deviceListWaiters.get(reqId);
        if (!waiter || waiter.connGen !== this.connGen) break;
        this.deviceListWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        waiter.cleanup?.();
        const rawDevices = Array.isArray(frame["devices"]) ? frame["devices"] : [];
        const devices: RelayDeviceInfo[] = [];
        for (const item of rawDevices) {
          if (!item || typeof item !== "object" || Array.isArray(item)) continue;
          const d = item as Record<string, unknown>;
          const deviceId = typeof d.device_id === "string" ? d.device_id : "";
          if (!deviceId) continue;
          devices.push({
            deviceId,
            deviceName: typeof d.device_name === "string" ? d.device_name : "",
            online: d.online === true,
            createdAt: typeof d.created_at === "number" ? d.created_at : 0,
            lastSeenAt: typeof d.last_seen_at === "number" ? d.last_seen_at : 0,
            isCurrent: d.is_current === true,
          });
        }
        waiter.resolve({ devices });
        break;
      }
      case "device_ok": {
        const reqId = typeof frame["req_id"] === "string" ? frame["req_id"] : "";
        if (!reqId) break;
        const waiter = this.deviceOpWaiters.get(reqId);
        if (!waiter || waiter.connGen !== this.connGen) break;
        this.deviceOpWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        // P2-03: 严格核对 op 与 device_id 与待决请求一致，不匹配按协议错误拒绝并触发远端设备列表重拉
        const respOp = typeof frame["op"] === "string" ? frame["op"] : "";
        const respDevId = typeof frame["device_id"] === "string" ? frame["device_id"] : "";
        if (respOp !== waiter.op || !respDevId || (waiter.deviceId && respDevId !== waiter.deviceId)) {
          waiter.resolve({
            ok: false,
            op: waiter.op,
            deviceId: waiter.deviceId,
            protocolError: true,
            error: "服务端返回的设备操作确认与请求不匹配，已重新同步设备列表",
          });
          break;
        }
        waiter.resolve({
          ok: true,
          op: waiter.op,
          deviceId: respDevId,
          ...(typeof frame["device_name"] === "string" ? { deviceName: frame["device_name"] } : {}),
          ...(typeof frame["device_count"] === "number" ? { deviceCount: frame["device_count"] } : {}),
        });
        break;
      }
      case "push_webhook_ok": {
        const reqId = typeof frame["req_id"] === "string" ? frame["req_id"] : "";
        if (!reqId) break;
        const waiter = this.pushWebhookWaiters.get(reqId);
        if (!waiter || waiter.connGen !== this.connGen) break;
        this.pushWebhookWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        const enabled = frame["enabled"] === true;
        const rawKind = frame["kind"];
        const kind: PushWebhookKind | undefined =
          rawKind === "bark" || rawKind === "ntfy" || rawKind === "unifiedpush" || rawKind === "webhook" ? rawKind : undefined;
        this.handlers.onPushWakeupState?.({
          supported: true,
          enabled,
          ...(kind ? { kind } : {}),
        });
        waiter.resolve({ ok: true, enabled, ...(kind ? { kind } : {}) });
        break;
      }
      case "queue_stats_ok": {
        const stats: RelayQueueStats = {
          count: typeof frame["count"] === "number" && Number.isFinite(frame["count"]) ? Math.max(0, Math.floor(frame["count"])) : 0,
          maxCount: typeof frame["max_count"] === "number" && Number.isFinite(frame["max_count"]) ? Math.max(1, Math.floor(frame["max_count"])) : 2000,
          bytes: typeof frame["bytes"] === "number" && Number.isFinite(frame["bytes"]) ? Math.max(0, Math.floor(frame["bytes"])) : 0,
          // 0 表示服务端不限制离线队列字节上限；Workers 与 Rust 私人中继默认均为 64 MiB
          maxBytes:
            typeof frame["max_bytes"] === "number" && Number.isFinite(frame["max_bytes"])
              ? Math.max(0, Math.floor(frame["max_bytes"]))
              : 64 * 1024 * 1024,
        };
        if (typeof frame["blob_bypass_enabled"] === "boolean") {
          const maxB =
            typeof frame["blob_max_bytes"] === "number" && Number.isFinite(frame["blob_max_bytes"])
              ? Math.max(0, Math.floor(frame["blob_max_bytes"]))
              : 0;
          this.blobBypassEnabled = frame["blob_bypass_enabled"];
          this.blobMaxBytes = this.blobBypassEnabled ? maxB : 0;
          this.handlers.onBlobBypassState?.({ enabled: this.blobBypassEnabled, maxBytes: this.blobMaxBytes });
        }
        this.handlers.onQueueStats?.(stats);
        const reqId = typeof frame["req_id"] === "string" ? frame["req_id"] : "";
        if (reqId) {
          const waiter = this.queueStatsWaiters.get(reqId);
          if (waiter && waiter.connGen === this.connGen) {
            this.queueStatsWaiters.delete(reqId);
            clearTimeout(waiter.timer);
            waiter.resolve(stats);
          }
        }
        break;
      }
      case "sync_message": {
        const fromDeviceId = typeof frame["from_device_id"] === "string" ? frame["from_device_id"] : "";
        const msgId = typeof frame["msg_id"] === "string" ? frame["msg_id"] : "";
        const blocks = Array.isArray(frame["blocks"])
          ? (frame["blocks"] as unknown[]).filter((x): x is string => typeof x === "string")
          : [];
        const rawQueueId = frame["queue_id"];
        const queueId = typeof rawQueueId === "number" && Number.isInteger(rawQueueId) ? rawQueueId : undefined;
        void this.dispatchSyncMessage(fromDeviceId, msgId, blocks, queueId);
        break;
      }
      case "sync_ack": {
        const msgId = typeof frame["msg_id"] === "string" ? frame["msg_id"] : "";
        const delivered = typeof frame["delivered"] === "number" ? frame["delivered"] : 0;
        const queued = typeof frame["queued"] === "number" ? frame["queued"] : 0;
        this.handlers.onSyncAck?.(msgId, delivered, queued);
        break;
      }
      case "visibility_ok": {
        const rawDisc = frame["discoverable"];
        const waiter = this.visibilityWaiters.shift();
        if (typeof rawDisc !== "boolean") {
          if (waiter) {
            clearTimeout(waiter.timer);
            waiter.resolve({ ok: false, error: "服务端返回的可见性确认无效" });
          }
          break;
        }
        this.handlers.onVisibilityState?.(rawDisc, null);
        if (waiter && waiter.connGen === this.connGen) {
          clearTimeout(waiter.timer);
          if (rawDisc === waiter.expected) {
            waiter.resolve({ ok: true, discoverable: rawDisc });
          } else {
            waiter.resolve({
              ok: false,
              discoverable: rawDisc,
              error: "服务端返回的可见性状态与请求不一致",
            });
          }
        }
        break;
      }
      case "directory": {
        // P2-2: 发起请求始终携带显式 req_id，严禁无 req_id 帧误结算其他在途请求
        const reqId = typeof frame["req_id"] === "string" ? frame["req_id"] : "";
        if (!reqId) break;
        const waiter = this.directoryWaiters.get(reqId);
        if (!waiter || waiter.connGen !== this.connGen) break;
        this.directoryWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        waiter.cleanup?.();
        const enabled = frame["enabled"] === true;
        const rawMembers = Array.isArray(frame["members"]) ? frame["members"] : [];
        const members: RelayDirectoryMember[] = [];
        for (const item of rawMembers) {
          if (!item || typeof item !== "object" || Array.isArray(item)) continue;
          const m = item as Record<string, unknown>;
          const fpr = String(m.fingerprint ?? "").replace(/[\s:-]+/g, "").toLowerCase();
          if (!/^[0-9a-f]{40}$/.test(fpr) && !/^[0-9a-f]{64}$/.test(fpr)) continue;
          const rawName = typeof m.display_name === "string" ? m.display_name.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim() : "";
          const displayName = [...rawName].slice(0, 64).join("") || fpr.slice(-16).toUpperCase();
          members.push({
            fingerprint: fpr,
            displayName,
            hasBundle: m.has_bundle === true,
            online: m.online === true,
          });
        }
        const total =
          typeof frame["total"] === "number" && Number.isSafeInteger(frame["total"]) && frame["total"] >= 0
            ? frame["total"]
            : members.length;
        waiter.resolve({
          enabled,
          members,
          total,
          hasMore: frame["has_more"] === true,
          rawCount: rawMembers.length,
        });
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
        const localMeta = parseBundleMeta(this.identity.getBundle());
        this.confirmedMaterialState =
          localMeta && localMeta.generation === rawGen && localMeta.hash === hash
            ? { generation: rawGen, hash, effectiveHash: localMeta.effectiveHash }
            : null;
        this.setPublishedBundleState?.({ generation: rawGen, hash });
        this.handlers.onBundlePublished?.(rawGen, hash);
        this.handlers.onBundlePublishResult?.({ status: "confirmed", generation: rawGen, hash });
        break;
      }
      case "message": {
        const rawQueueId = frame["queue_id"];
        const queueId = typeof rawQueueId === "number" && Number.isInteger(rawQueueId) ? rawQueueId : undefined;
        const queuedAt = normalizeServerTimestampMs(frame["created_at"]);
        this.handlers.onMessage?.(
          frame["from"] as string,
          (frame["group_id"] as string | null) ?? null,
          frame["msg_id"] as string,
          (frame["blocks"] as string[]) ?? [],
          queueId,
          queuedAt,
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
      case "delivered": {
        const msgId = typeof frame["msg_id"] === "string" ? frame["msg_id"].trim() : "";
        const to = typeof frame["to"] === "string" ? frame["to"].trim() : "";
        if (msgId && to) {
          this.handlers.onDelivered?.(msgId, to);
        }
        break;
      }
      case "key": {
        const fpr = String(frame["fingerprint"] ?? "").trim().toLowerCase();
        if (!fpr) break;
        const publicKey = (frame["public_key"] as string | null) ?? null;
        const bundle = typeof frame["bundle"] === "string" && frame["bundle"].trim() ? frame["bundle"].trim() : null;
        // P1-15: 优先返回包含抗量子公钥的 bundle，避免按指纹添加时静默降级为纯 PGP
        // 若由 keyLookupOnce 主动发起（如邀请人 expectedBundleHash 防篡改核验），通知等待者独占决定是否入库，
        // 同时以 handledByWaiter=true 告知 onKey 清理并发 inFlightKeyLookupsRef 而不执行自动加人。
        const waiters = this.keyWaiters.get(fpr);
        let handledByWaiter = false;
        if (waiters && waiters.size > 0) {
          handledByWaiter = true;
          const snapshot = [...waiters];
          this.keyWaiters.delete(fpr);
          const mat = bundle ?? publicKey;
          const lookupResult: RelayKeyLookupResult = mat
            ? { status: "found", publicKey, bundle, material: mat }
            : { status: "not_found" };
          for (const entry of snapshot) {
            entry.finish(lookupResult);
          }
        }
        this.handlers.onKey?.(fpr, publicKey, bundle, handledByWaiter);
        break;
      }
      case "error": {
        const code = String(frame["code"] ?? "");
        const message = (frame["message"] as string) ?? "";
        const ctx: RelayErrorContext = {
          ...(typeof frame["op"] === "string" ? { op: frame["op"] } : {}),
          ...(typeof frame["req_id"] === "string" ? { reqId: frame["req_id"] } : {}),
          ...(typeof frame["msg_id"] === "string" ? { msgId: frame["msg_id"] } : {}),
          ...(typeof frame["target"] === "string" ? { target: frame["target"] } : {}),
          ...(typeof frame["target_device_id"] === "string" ? { targetDeviceId: frame["target_device_id"] } : {}),
          ...(typeof frame["group_id"] === "string" ? { groupId: frame["group_id"] } : {}),
        };
        const hasCtx = Object.keys(ctx).length > 0;
        if (typeof frame["nonce"] === "string" && frame["nonce"]) {
          this.nonce = frame["nonce"];
        }
        if (code === "rate_limited") {
          // I-4: 命中中继 30 帧/秒限流时立即冷却 key_lookup 调度器并通知在途查钥退避，避免阻塞至超时
          this.keyLookupBlockedUntil = Math.max(this.keyLookupBlockedUntil, Date.now() + 1100);
          if ((!ctx.op || ctx.op === "key_lookup") && this.keyWaiters.size > 0) {
            const activeSets = [...this.keyWaiters.values()];
            this.keyWaiters.clear();
            for (const waiters of activeSets) {
              for (const entry of [...waiters]) {
                entry.finish({ status: "rate_limited" });
              }
            }
          }
        }
        if (TARGET_RELAY_ERROR_CODES.has(code)) {
          this.handlers.onError?.(code, message, false, hasCtx ? ctx : undefined);
          return;
        }
        const settleDirError = (kind: "unsupported" | "error") => {
          const resolveOne = (id: string) => {
            const w = this.directoryWaiters.get(id);
            if (!w || w.connGen !== this.connGen) return;
            this.directoryWaiters.delete(id);
            clearTimeout(w.timer);
            w.cleanup?.();
            if (kind === "unsupported") {
              w.resolve({
                enabled: false,
                unsupported: true,
                members: [],
                total: 0,
                hasMore: false,
                rawCount: 0,
              });
            } else {
              w.reject(new Error(message || code));
            }
          };
          if (ctx.reqId) {
            resolveOne(ctx.reqId);
            return;
          }
          for (const id of [...this.directoryWaiters.keys()]) {
            resolveOne(id);
          }
        };
        // P1-4: 仅依据结构化 ctx.op 或锚定提取出的被拒帧/变体名路由错误，绝不在 expected one of 列表上做子串匹配
        const isUnsupportedCode = code === "bad_frame" || code === "unknown_type";
        const rejectedType = ctx.op ? ctx.op.toLowerCase() : extractRejectedFrameType(message);
        const messageIndicatesUnsupported = /unknown variant|unknown(?:\s+frame)?(?:\s+type)?|未知帧类型|不支持/i.test(message);

        if (rejectedType === "update_bundle" && isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
          this.updateBundleUnsupported = true;
          this.inFlightBundlePublish = null;
          this.handlers.onBundlePublishResult?.({
            status: "unsupported",
            message: message || "中继服务端不支持 update_bundle",
          });
          return;
        }
        if (rejectedType === "set_discoverable") {
          const waiter = this.visibilityWaiters.shift();
          if (waiter && waiter.connGen === this.connGen) {
            clearTimeout(waiter.timer);
            if (isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
              waiter.resolve({
                ok: false,
                unsupported: true,
                error: message || "当前中继服务端不支持隐藏开关",
              });
            } else {
              waiter.resolve({ ok: false, error: message || code });
            }
          }
          return;
        }
        if (rejectedType === "directory_list") {
          if (isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
            settleDirError("unsupported");
          } else {
            settleDirError("error");
          }
          return;
        }
        if (rejectedType === "device_list") {
          const resolveOne = (id: string) => {
            const w = this.deviceListWaiters.get(id);
            if (!w || w.connGen !== this.connGen) return;
            this.deviceListWaiters.delete(id);
            clearTimeout(w.timer);
            w.cleanup?.();
            if (isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
              w.resolve({ devices: [], unsupported: true });
            } else {
              w.reject(new Error(message || code));
            }
          };
          if (ctx.reqId) resolveOne(ctx.reqId);
          else for (const id of [...this.deviceListWaiters.keys()]) resolveOne(id);
          return;
        }
        if (rejectedType === "device_rename" || rejectedType === "device_revoke") {
          const resolveOne = (id: string) => {
            const w = this.deviceOpWaiters.get(id);
            if (!w || w.connGen !== this.connGen || w.op !== rejectedType) return;
            this.deviceOpWaiters.delete(id);
            clearTimeout(w.timer);
            if (isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
              w.resolve({ ok: false, op: w.op, deviceId: w.deviceId, unsupported: true, error: message || "中继不支持设备管理" });
            } else {
              w.resolve({ ok: false, op: w.op, deviceId: w.deviceId, error: message || code });
            }
          };
          if (ctx.reqId) resolveOne(ctx.reqId);
          else for (const id of [...this.deviceOpWaiters.keys()]) resolveOne(id);
          return;
        }
        if (rejectedType === "set_push_webhook") {
          const resolveOne = (id: string) => {
            const w = this.pushWebhookWaiters.get(id);
            if (!w || w.connGen !== this.connGen) return;
            this.pushWebhookWaiters.delete(id);
            clearTimeout(w.timer);
            if (isUnsupportedCode && (!ctx.op || messageIndicatesUnsupported)) {
              w.resolve({
                ok: false,
                unsupported: true,
                error: message || "当前中继版本暂不支持离线唤醒推送",
              });
            } else {
              w.resolve({ ok: false, error: message || code });
            }
          };
          if (ctx.reqId) resolveOne(ctx.reqId);
          else for (const id of [...this.pushWebhookWaiters.keys()]) resolveOne(id);
          return;
        }
        if (rejectedType === "queue_stats") {
          const resolveOne = (id: string) => {
            const w = this.queueStatsWaiters.get(id);
            if (!w || w.connGen !== this.connGen) return;
            this.queueStatsWaiters.delete(id);
            clearTimeout(w.timer);
            w.resolve(null);
          };
          if (ctx.reqId) resolveOne(ctx.reqId);
          else for (const id of [...this.queueStatsWaiters.keys()]) resolveOne(id);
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
          if (code === "device_revoked") {
            this.setToken("");
          }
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
    const dev = this.getDeviceInfo?.() ?? null;
    if (token) {
      this.lastSentBundleMeta = null;
      this.pendingAuth = "resume";
      const desired = this.desiredDiscoverable();
      this.ws?.send(
        JSON.stringify({
          type: "resume",
          token,
          ...(typeof desired === "boolean" ? { discoverable: desired } : {}),
          ...(dev?.deviceId ? { device_id: dev.deviceId, device_name: dev.deviceName } : {}),
        }),
      );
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
          ? { generation: bundleMeta.generation, hash: bundleMeta.hash, effectiveHash: bundleMeta.effectiveHash }
          : null;
        const desired = this.desiredDiscoverable();
        const dev = this.getDeviceInfo?.() ?? null;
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
              ...(typeof desired === "boolean" ? { discoverable: desired } : {}),
              ...(dev?.deviceId ? { device_id: dev.deviceId, device_name: dev.deviceName } : {}),
              ...(this.secret ? { secret: this.secret } : {}),
            }),
          );
        } else {
          socket.send(
            JSON.stringify({
              type: "auth",
              fingerprint: fpr,
              sig_b64: sig,
              ...(typeof desired === "boolean" ? { discoverable: desired } : {}),
              ...(dev?.deviceId ? { device_id: dev.deviceId, device_name: dev.deviceName } : {}),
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

  /** 派发多端同步帧并返回其异步处理完成 Promise（零业务副作用，同时便于确定性等待处理收束） */
  dispatchSyncMessage(fromDeviceId: string, msgId: string, blocks: string[], queueId?: number): Promise<void> {
    const res = this.handlers.onSyncMessage?.(fromDeviceId, msgId, blocks, queueId);
    return Promise.resolve(res).then(() => undefined);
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
    status: "sent" | "up_to_date" | "stale" | "unsupported" | "offline";
    generation?: number;
    serverGeneration?: number;
    hash?: string;
  } {
    if (!this.ws || this.status !== "online") return { status: "offline" };
    if (this.updateBundleUnsupported) return { status: "unsupported" };
    const meta = parseBundleMeta(this.identity.getBundle());
    if (!meta) return { status: "offline" };
    const published = this.getPublishedBundleState?.() ?? null;
    // P1-05: 若中继已发布更高代次密钥束，绝不尝试用旧备份材料回滚覆盖，转为非阻塞恢复引导
    if (published && meta.generation < published.generation) {
      this.handlers.onStaleBundleDetected?.(meta.generation, published.generation);
      return {
        status: "stale",
        generation: meta.generation,
        serverGeneration: published.generation,
        hash: meta.hash,
      };
    }
    const confirmedMaterialMatches =
      this.confirmedMaterialState !== null &&
      this.confirmedMaterialState.generation === meta.generation &&
      this.confirmedMaterialState.hash === published?.hash &&
      this.confirmedMaterialState.effectiveHash === meta.effectiveHash;
    if (
      !force &&
      published &&
      published.generation === meta.generation &&
      (published.hash === meta.hash || confirmedMaterialMatches)
    ) {
      return { status: "up_to_date", generation: meta.generation, hash: published.hash };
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

  /** 发送同账号多设备自同步密文块（P2-02: 显式传入空字符串/null/非法 targetDeviceId 时严格拒绝，绝不静默降级为广播） */
  syncSend(msgId: string, blocks: string[], targetDeviceId?: string): boolean {
    if (targetDeviceId !== undefined) {
      if (!isValidDeviceId(targetDeviceId)) {
        return false;
      }
      return this.sendRaw({
        type: "sync_send",
        msg_id: msgId,
        blocks,
        target_device_id: targetDeviceId,
      });
    }
    return this.sendRaw({
      type: "sync_send",
      msg_id: msgId,
      blocks,
    });
  }

  /** 列出当前账号在中继登记的设备列表 */
  listDevices(opts?: { signal?: AbortSignal; timeoutMs?: number }): Promise<RelayDeviceListResult> {
    if (!this.ws || this.status !== "online") {
      return Promise.reject(new Error("请先连接私人中继"));
    }
    if (opts?.signal?.aborted) {
      return Promise.reject(new Error("查询已取消"));
    }
    const gen = this.connGen;
    const reqId = `devl_${Date.now().toString(36)}_${++this.devReqSeq}`;
    const timeoutMs = opts?.timeoutMs ?? 8000;
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const entry = this.deviceListWaiters.get(reqId);
        if (!entry) return;
        this.deviceListWaiters.delete(reqId);
        clearTimeout(entry.timer);
        reject(new Error("查询已取消"));
      };
      const timer = setTimeout(() => {
        const entry = this.deviceListWaiters.get(reqId);
        if (!entry) return;
        this.deviceListWaiters.delete(reqId);
        entry.cleanup?.();
        reject(new Error("查询设备列表超时，请重试"));
      }, timeoutMs);
      const cleanup = opts?.signal ? () => opts.signal!.removeEventListener("abort", onAbort) : undefined;
      if (opts?.signal) opts.signal.addEventListener("abort", onAbort, { once: true });
      this.deviceListWaiters.set(reqId, { connGen: gen, resolve, reject, timer, cleanup });
      if (!this.sendRaw({ type: "device_list", req_id: reqId })) {
        this.deviceListWaiters.delete(reqId);
        clearTimeout(timer);
        cleanup?.();
        reject(new Error("请先连接私人中继"));
      }
    });
  }

  renameDevice(deviceName: string, deviceId?: string, opts?: { timeoutMs?: number }): Promise<RelayDeviceOpResult> {
    if (deviceId !== undefined && !isValidDeviceId(deviceId)) {
      return Promise.resolve({
        ok: false,
        op: "device_rename",
        deviceId: typeof deviceId === "string" ? deviceId : "",
        error: "device_id 格式无效",
      });
    }
    const targetId = deviceId ?? this.getDeviceInfo?.()?.deviceId ?? "";
    if (!this.ws || this.status !== "online") {
      return Promise.resolve({ ok: false, op: "device_rename", deviceId: targetId, error: "中继未连接" });
    }
    const gen = this.connGen;
    const reqId = `devr_${Date.now().toString(36)}_${++this.devReqSeq}`;
    const timeoutMs = opts?.timeoutMs ?? 8000;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.deviceOpWaiters.delete(reqId);
        resolve({ ok: false, op: "device_rename", deviceId: targetId, error: "等待中继确认超时，请重试" });
      }, timeoutMs);
      this.deviceOpWaiters.set(reqId, { connGen: gen, op: "device_rename", deviceId: targetId, resolve, timer });
      if (
        !this.sendRaw({
          type: "device_rename",
          req_id: reqId,
          ...(deviceId !== undefined ? { device_id: deviceId } : {}),
          device_name: deviceName,
        })
      ) {
        clearTimeout(timer);
        this.deviceOpWaiters.delete(reqId);
        resolve({ ok: false, op: "device_rename", deviceId: targetId, error: "发送请求失败，中继未在线" });
      }
    });
  }

  revokeDevice(deviceId: string, opts?: { timeoutMs?: number }): Promise<RelayDeviceOpResult> {
    if (!this.ws || this.status !== "online") {
      return Promise.resolve({ ok: false, op: "device_revoke", deviceId, error: "中继未连接" });
    }
    const gen = this.connGen;
    const reqId = `devk_${Date.now().toString(36)}_${++this.devReqSeq}`;
    const timeoutMs = opts?.timeoutMs ?? 8000;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.deviceOpWaiters.delete(reqId);
        resolve({ ok: false, op: "device_revoke", deviceId, error: "等待中继确认超时，请重试" });
      }, timeoutMs);
      this.deviceOpWaiters.set(reqId, { connGen: gen, op: "device_revoke", deviceId, resolve, timer });
      if (!this.sendRaw({ type: "device_revoke", req_id: reqId, device_id: deviceId })) {
        clearTimeout(timer);
        this.deviceOpWaiters.delete(reqId);
        resolve({ ok: false, op: "device_revoke", deviceId, error: "发送请求失败，中继未在线" });
      }
    });
  }

  private applyBlobAndQueueState(frame: Record<string, unknown>) {
    const blobEnabled = frame["blob_bypass_enabled"] === true;
    const blobMax =
      typeof frame["blob_max_bytes"] === "number" && Number.isFinite(frame["blob_max_bytes"])
        ? Math.max(0, Math.floor(frame["blob_max_bytes"]))
        : 0;
    this.blobBypassEnabled = blobEnabled;
    this.blobMaxBytes = blobEnabled ? blobMax : 0;
    this.handlers.onBlobBypassState?.({ enabled: this.blobBypassEnabled, maxBytes: this.blobMaxBytes });

    const qs = frame["queue_stats"];
    if (qs && typeof qs === "object" && !Array.isArray(qs)) {
      const r = qs as Record<string, unknown>;
      const stats: RelayQueueStats = {
        count: typeof r.count === "number" && Number.isFinite(r.count) ? Math.max(0, Math.floor(r.count)) : 0,
        maxCount: typeof r.max_count === "number" && Number.isFinite(r.max_count) ? Math.max(1, Math.floor(r.max_count)) : 2000,
        bytes: typeof r.bytes === "number" && Number.isFinite(r.bytes) ? Math.max(0, Math.floor(r.bytes)) : 0,
        maxBytes:
          typeof r.max_bytes === "number" && Number.isFinite(r.max_bytes)
            ? Math.max(0, Math.floor(r.max_bytes))
            : 64 * 1024 * 1024,
      };
      this.handlers.onQueueStats?.(stats);
    }
  }

  getActiveToken(): string | null {
    return this.getToken();
  }

  requestQueueStats(opts?: { timeoutMs?: number }): Promise<RelayQueueStats | null> {
    if (!this.ws || this.status !== "online") {
      return Promise.resolve(null);
    }
    const gen = this.connGen;
    const reqId = `qs_${Date.now().toString(36)}_${++this.devReqSeq}`;
    const timeoutMs = opts?.timeoutMs ?? 6000;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.queueStatsWaiters.delete(reqId);
        resolve(null);
      }, timeoutMs);
      this.queueStatsWaiters.set(reqId, { connGen: gen, resolve, timer });
      if (!this.sendRaw({ type: "queue_stats", req_id: reqId })) {
        clearTimeout(timer);
        this.queueStatsWaiters.delete(reqId);
        resolve(null);
      }
    });
  }

  /** 配置或清除当前设备的零明文离线唤醒推送 Webhook（Bark / ntfy / 通用 Webhook） */
  setPushWebhook(
    url: string | null,
    kind?: PushWebhookKind,
    opts?: { timeoutMs?: number },
  ): Promise<RelayPushWebhookResult> {
    if (!this.ws || this.status !== "online") {
      return Promise.resolve({ ok: false, error: "中继未连接" });
    }
    const gen = this.connGen;
    const reqId = `push_${Date.now().toString(36)}_${++this.devReqSeq}`;
    const timeoutMs = opts?.timeoutMs ?? 8000;
    const cleanUrl = typeof url === "string" ? url.trim() : null;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pushWebhookWaiters.delete(reqId);
        resolve({ ok: false, error: "等待中继确认超时，请重试" });
      }, timeoutMs);
      this.pushWebhookWaiters.set(reqId, { connGen: gen, resolve, timer });
      if (
        !this.sendRaw({
          type: "set_push_webhook",
          req_id: reqId,
          url: cleanUrl || null,
          ...(kind ? { kind } : {}),
        })
      ) {
        clearTimeout(timer);
        this.pushWebhookWaiters.delete(reqId);
        resolve({ ok: false, error: "发送请求失败，中继未在线" });
      }
    });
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

  /** 动态更新本账号在当前中继成员目录中的可见性，严格等待服务端 visibility_ok 确认 */
  setDiscoverable(discoverable: boolean, timeoutMs = 8000): Promise<RelayVisibilityUpdateResult> {
    if (!this.ws || this.status !== "online") {
      return Promise.resolve({ ok: false, error: "中继未连接" });
    }
    const gen = this.connGen;
    return new Promise((resolve) => {
      const waiter = {
        connGen: gen,
        expected: discoverable,
        resolve: (res: RelayVisibilityUpdateResult) => resolve(res),
        timer: setTimeout(() => {
          const idx = this.visibilityWaiters.indexOf(waiter);
          if (idx >= 0) this.visibilityWaiters.splice(idx, 1);
          resolve({ ok: false, error: "等待中继确认超时，请重试" });
        }, timeoutMs),
      };
      this.visibilityWaiters.push(waiter);
      if (!this.sendRaw({ type: "set_discoverable", discoverable })) {
        clearTimeout(waiter.timer);
        const idx = this.visibilityWaiters.indexOf(waiter);
        if (idx >= 0) this.visibilityWaiters.splice(idx, 1);
        resolve({ ok: false, error: "发送请求失败，中继未在线" });
      }
    });
  }

  /** 查询当前中继的可发现成员目录（按 req_id 精确关联并支持 AbortSignal 与旧版兼容探测） */
  listDirectory(opts?: {
    query?: string;
    limit?: number;
    offset?: number;
    signal?: AbortSignal;
    timeoutMs?: number;
  }): Promise<RelayDirectoryResult> {
    if (!this.ws || this.status !== "online") {
      return Promise.reject(new Error("请先连接私人中继"));
    }
    if (opts?.signal?.aborted) {
      return Promise.reject(new Error("查询已取消"));
    }
    const gen = this.connGen;
    const reqId = `dir_${Date.now().toString(36)}_${++this.dirReqSeq}`;
    const query = [...(opts?.query ?? "").trim()].slice(0, 128).join("");
    const limit = Math.min(100, Math.max(1, Math.floor(opts?.limit ?? 50)));
    const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
    const timeoutMs = opts?.timeoutMs ?? 8000;

    return new Promise((resolve, reject) => {
      const onAbort = () => {
        const entry = this.directoryWaiters.get(reqId);
        if (!entry) return;
        this.directoryWaiters.delete(reqId);
        clearTimeout(entry.timer);
        reject(new Error("查询已取消"));
      };
      const timer = setTimeout(() => {
        const entry = this.directoryWaiters.get(reqId);
        if (!entry) return;
        this.directoryWaiters.delete(reqId);
        entry.cleanup?.();
        reject(new Error("查询同中继成员超时，请重试"));
      }, timeoutMs);
      const cleanup = opts?.signal
        ? () => opts.signal!.removeEventListener("abort", onAbort)
        : undefined;
      if (opts?.signal) opts.signal.addEventListener("abort", onAbort, { once: true });

      this.directoryWaiters.set(reqId, { connGen: gen, resolve, reject, timer, cleanup });
      if (
        !this.sendRaw({
          type: "directory_list",
          req_id: reqId,
          ...(query ? { query } : {}),
          limit,
          offset,
        })
      ) {
        this.directoryWaiters.delete(reqId);
        clearTimeout(timer);
        cleanup?.();
        reject(new Error("请先连接私人中继"));
      }
    });
  }

  /** 一次性查询公钥（返回明确的状态区分 found / not_found / timeout / rate_limited / offline；按连接限速排程以留足发包额度，支持同指纹并发复用） */
  keyLookupOnceDetailed(fingerprint: string, timeoutMs = 5000): Promise<RelayKeyLookupResult> {
    return new Promise((resolve) => {
      const norm = fingerprint.trim().toLowerCase();
      if (!norm) {
        resolve({ status: "not_found" });
        return;
      }
      if (!this.ws || this.status !== "online") {
        resolve({ status: "offline" });
        return;
      }
      // 若同指纹已有在途查钥，直接挂载等待结果，不额外消耗限流配额
      const existingSet = this.keyWaiters.get(norm);
      if (existingSet && existingSet.size > 0) {
        this.attachKeyWaiter(norm, timeoutMs, resolve);
        return;
      }
      // I4: 队列中若已存在同连接、同指纹的排队项，直接合并等待者（出队发帧时再各自起算超时），绝不重复发帧
      const queuedExisting = this.keyLookupQueue.find((q) => q.norm === norm && q.connGen === this.connGen);
      if (queuedExisting) {
        queuedExisting.waiters.push({ timeoutMs, resolve });
        return;
      }
      this.keyLookupQueue.push({
        norm,
        connGen: this.connGen,
        waiters: [{ timeoutMs, resolve }],
      });
      this.pumpKeyLookupQueue();
    });
  }

  private attachKeyWaiter(
    norm: string,
    timeoutMs: number,
    resolve: (res: RelayKeyLookupResult) => void,
  ): { connGen: number; finish: (res: RelayKeyLookupResult) => void } {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const entry = {
      connGen: this.connGen,
      finish: (res: RelayKeyLookupResult) => {
        if (done) return;
        done = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        const set = this.keyWaiters.get(norm);
        if (set) {
          set.delete(entry);
          if (set.size === 0) this.keyWaiters.delete(norm);
        }
        resolve(res);
        // 释放并发位后尝试继续推进队列中的后续群成员查钥
        if (this.keyLookupQueue.length > 0) {
          this.pumpKeyLookupQueue();
        }
      },
    };
    let set = this.keyWaiters.get(norm);
    if (!set) {
      set = new Set();
      this.keyWaiters.set(norm, set);
    }
    set.add(entry);
    timer = setTimeout(() => entry.finish({ status: "timeout" }), timeoutMs);
    return entry;
  }

  private pumpKeyLookupQueue() {
    if (this.keyLookupQueueTimer) {
      clearTimeout(this.keyLookupQueueTimer);
      this.keyLookupQueueTimer = null;
    }
    const KEY_LOOKUP_WINDOW_MS = 1000;
    // 双中继均限制 30 非 ACK 帧/秒；key_lookup 限速 18/秒并限制 6 路在途并发，预留 12 帧/秒给正常发包与同步
    const KEY_LOOKUP_MAX_PER_WINDOW = 18;
    const KEY_LOOKUP_MAX_CONCURRENT = 6;

    while (this.keyLookupQueue.length > 0) {
      const next = this.keyLookupQueue[0];
      if (next.connGen !== this.connGen || !this.ws || this.status !== "online") {
        this.keyLookupQueue.shift();
        for (const w of next.waiters) {
          w.resolve({ status: "offline" });
        }
        continue;
      }
      // 同指纹若已在途，直接并入等待者，不占新配额
      const existing = this.keyWaiters.get(next.norm);
      if (existing && existing.size > 0) {
        this.keyLookupQueue.shift();
        for (const w of next.waiters) {
          this.attachKeyWaiter(next.norm, w.timeoutMs, w.resolve);
        }
        continue;
      }
      const now = Date.now();
      if (now < this.keyLookupBlockedUntil) {
        const waitMs = Math.max(20, this.keyLookupBlockedUntil - now);
        this.keyLookupQueueTimer = setTimeout(() => this.pumpKeyLookupQueue(), waitMs);
        return;
      }
      while (
        this.keyLookupDispatchTimes.length > 0 &&
        now - this.keyLookupDispatchTimes[0] >= KEY_LOOKUP_WINDOW_MS
      ) {
        this.keyLookupDispatchTimes.shift();
      }
      if (this.keyWaiters.size >= KEY_LOOKUP_MAX_CONCURRENT) {
        return;
      }
      if (this.keyLookupDispatchTimes.length >= KEY_LOOKUP_MAX_PER_WINDOW) {
        const waitMs = Math.max(20, KEY_LOOKUP_WINDOW_MS - (now - this.keyLookupDispatchTimes[0]) + 15);
        this.keyLookupQueueTimer = setTimeout(() => this.pumpKeyLookupQueue(), waitMs);
        return;
      }
      this.keyLookupQueue.shift();
      const attached = next.waiters.map((w) => this.attachKeyWaiter(next.norm, w.timeoutMs, w.resolve));
      this.keyLookupDispatchTimes.push(now);
      if (!this.keyLookup(next.norm)) {
        for (const entry of attached) {
          entry.finish({ status: "offline" });
        }
      }
    }
  }

  /** 一次性查询公钥（Promise 化，支持同指纹并发独立等待者，超时仅注销自身，绝不覆盖/误删兄弟等待者） */
  async keyLookupOnce(fingerprint: string, timeoutMs = 5000): Promise<string | null> {
    const res = await this.keyLookupOnceDetailed(fingerprint, timeoutMs);
    return res.status === "found" ? res.material : null;
  }

  private keyWaiters = new Map<string, Set<{ connGen: number; finish: (res: RelayKeyLookupResult) => void }>>();
  private keyLookupQueue: Array<{
    norm: string;
    connGen: number;
    waiters: Array<{ timeoutMs: number; resolve: (res: RelayKeyLookupResult) => void }>;
  }> = [];
  private keyLookupDispatchTimes: number[] = [];
  private keyLookupQueueTimer: ReturnType<typeof setTimeout> | null = null;
  private keyLookupBlockedUntil = 0;
}
