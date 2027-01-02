// Serverless 房间邀请链接、口令生成与一键部署配置辅助工具
import { sha256 } from "./pq";
import { toHex } from "./bundle";
import type { RoomMode } from "./types";

export const PIGEON_GITHUB_OWNER = "EventHorizonXT";
export const PIGEON_GITHUB_REPO_NAME = "pigeon";
export const PIGEON_GITHUB_REPO = `https://github.com/${PIGEON_GITHUB_OWNER}/${PIGEON_GITHUB_REPO_NAME}`;
export const PIGEON_RELEASES_URL = `${PIGEON_GITHUB_REPO}/releases/latest`;
export const PIGEON_CLOUDFLARE_TEMPLATE_URL = `${PIGEON_GITHUB_REPO}/tree/main/pigeon-room/cloudflare`;
export const PIGEON_CLOUDFLARE_RELAY_TEMPLATE_URL = `${PIGEON_GITHUB_REPO}/tree/main/pigeon-relay/cloudflare`;
export const PIGEON_VERCEL_TEMPLATE_URL = `${PIGEON_GITHUB_REPO}/tree/main/pigeon-room/vercel`;

/** 官方 Cloudflare Workers 一键部署链接（克隆独立的 pigeon-room/cloudflare 单房间子目录） */
export function buildCloudflareDeployUrl(): string {
  return `https://deploy.workers.cloudflare.com/?url=${PIGEON_CLOUDFLARE_TEMPLATE_URL}`;
}

/** 官方 Cloudflare Workers 私人中继一键部署链接（1 个 Worker = 全部私聊 + 无限群聊） */
export function buildCloudflareRelayDeployUrl(): string {
  return `https://deploy.workers.cloudflare.com/?url=${PIGEON_CLOUDFLARE_RELAY_TEMPLATE_URL}`;
}

/** 官方 Vercel 一键部署链接（克隆独立的 pigeon-room/vercel 子目录并预填所需环境变量清单；受限模式自动附带 ALLOWED_FPRS，P1-22） */
export function buildVercelDeployUrl(
  opts: { projectName?: string; restricted?: boolean; joinApproval?: boolean; adminFprs?: boolean } = {},
): string {
  const project =
    (opts.projectName ?? "pigeon-room")
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48) || "pigeon-room";
  const envKeys = [
    "ROOM_MODE",
    "ROOM_NAME",
    "ROOM_SECRET",
    ...(opts.joinApproval ? ["JOIN_APPROVAL"] : []),
    ...(opts.adminFprs ? ["ADMIN_FPRS"] : []),
    ...(opts.restricted ? ["ALLOWED_FPRS"] : []),
    "UPSTASH_REDIS_REST_URL",
    "UPSTASH_REDIS_REST_TOKEN",
    "REDIS_KEY_PREFIX",
  ];
  const params = new URLSearchParams({
    "repository-url": PIGEON_VERCEL_TEMPLATE_URL,
    "project-name": project,
    "repository-name": project,
    env: envKeys.join(","),
    envDescription: opts.restricted
      ? "配置房间类型（dm 或 group）、名称、高熵口令、指纹白名单 ALLOWED_FPRS 以及 Upstash Redis REST 凭证"
      : "配置房间类型（dm 或 group）、名称、高熵加入口令，以及 Upstash Redis REST 凭证",
    envLink: `${PIGEON_GITHUB_REPO}/blob/main/pigeon-room/vercel/README.md`,
  });
  return `https://vercel.com/new/clone?${params.toString()}`;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

export interface ParsedRoomInvite {
  url: string;
  secret: string;
  name: string;
  /** 可选：预期对端指纹（防中继在首次加入时篡改 DM 对端） */
  peer?: string;
}

/** 由标准化房间 URL 派生稳定的本地群组 ID（仅规范化协议和主机大小写，保留路径大小写语义，P1-29） */
export function stableGroupIdForRoomUrl(url: string): string {
  const normalized = normalizeRoomHttpUrl(url);
  const hash = toHex(sha256(new TextEncoder().encode(`pigeon-room-group:${normalized}`))).slice(0, 16);
  return `sr_${hash}`;
}

/** 标准化 Serverless 房间基础 HTTP(S) URL：非本机地址强制 HTTPS（P1-06），保留路径大小写（P1-29） */
export function normalizeRoomHttpUrl(input: string, opts?: { allowInsecure?: boolean }): string {
  let s = input.trim();
  if (!s) throw new Error("请输入房间地址");
  if (/^wss:\/\//i.test(s)) s = "https://" + s.slice(6);
  else if (/^ws:\/\//i.test(s)) s = "http://" + s.slice(5);
  else if (!/^https?:\/\//i.test(s)) {
    const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(s);
    s = (isLocal ? "http://" : "https://") + s;
  }
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    throw new Error("房间地址格式无效");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("房间地址必须为 https:// 或 wss://（本机开发允许 http://localhost）");
  }
  if (parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname) && !opts?.allowInsecure) {
    throw new Error("禁止向非本机房间使用明文 http:// 传输口令与凭据，请改用 https://");
  }
  let pathname = parsed.pathname.replace(/\/+$/, "");
  pathname = pathname.replace(/\/(ws|health|api\/health|api\/room)$/i, "");
  return `${parsed.origin}${pathname}`;
}

/** 将 HTTP(S) 房间地址转为 WebSocket /ws 地址 */
export function toRoomWsUrl(httpBaseUrl: string, opts?: { allowInsecure?: boolean }): string {
  const base = normalizeRoomHttpUrl(httpBaseUrl, opts);
  if (base.startsWith("https://")) return "wss://" + base.slice(8) + "/ws";
  return "ws://" + base.slice(7) + "/ws";
}

/** 生成可复制分享的密鸽房间邀请链接 */
export function buildRoomInvite(opts: { url: string; secret?: string; name?: string; peer?: string }): string {
  const base = normalizeRoomHttpUrl(opts.url);
  const params = new URLSearchParams();
  params.set("url", base);
  if (opts.secret && opts.secret.trim()) params.set("secret", opts.secret.trim());
  if (opts.name && opts.name.trim()) params.set("name", opts.name.trim());
  if (opts.peer && opts.peer.trim()) params.set("peer", opts.peer.trim().replace(/\s+/g, "").toLowerCase());
  return `pigeon://room?${params.toString()}`;
}

/** 解析邀请链接（支持 pigeon://room?... 或直接粘贴 URL） */
export function parseRoomInvite(raw: string): ParsedRoomInvite {
  const text = raw.trim();
  if (!text) throw new Error("请输入房间地址或邀请链接");

  if (/^pigeon:\/\/room\b/i.test(text)) {
    const qIdx = text.indexOf("?");
    const params = new URLSearchParams(qIdx >= 0 ? text.slice(qIdx + 1) : "");
    const rawUrl = params.get("url");
    if (!rawUrl) throw new Error("邀请链接缺少房间地址（url）");
    const peer = (params.get("peer") ?? "").trim().replace(/\s+/g, "").toLowerCase();
    return {
      url: normalizeRoomHttpUrl(rawUrl),
      secret: (params.get("secret") ?? "").trim(),
      name: (params.get("name") ?? "").trim(),
      ...(peer ? { peer } : {}),
    };
  }

  return {
    url: normalizeRoomHttpUrl(text),
    secret: "",
    name: "",
  };
}

/** 生成高熵 URL-safe 房间加入口令（默认 18 字节 -> 24 位字符） */
export function generateRoomSecret(byteLength = 18): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  let bin = "";
  for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** 根据房间名生成合法的 Cloudflare Worker 名称 */
export function sanitizeWorkerName(name: string, mode: RoomMode): string {
  const ascii = name
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return ascii ? `pigeon-${mode}-${ascii}` : `pigeon-${mode}-room`;
}

export interface DeployConfigInput {
  mode: RoomMode;
  roomName: string;
  secret: string;
  allowedFprs?: string[];
  joinApproval?: boolean;
  adminFprs?: string[];
  workerName?: string;
}

export interface EnvPair {
  key: string;
  value: string;
  secret?: boolean;
  note: string;
}

export function buildRoomEnvPairs(input: DeployConfigInput): EnvPair[] {
  const fprs = (input.allowedFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean);
  const admins = (input.adminFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean);
  const pairs: EnvPair[] = [
    {
      key: "ROOM_MODE",
      value: input.mode,
      note: input.mode === "dm" ? "双人私聊（满 2 人自动锁房）" : "多人群聊（上限 128 人）",
    },
    {
      key: "ROOM_NAME",
      value: input.roomName.trim() || (input.mode === "dm" ? "密鸽私聊" : "密鸽群聊"),
      note: "连接后在客户端显示的房间名",
    },
  ];
  if (input.secret.trim()) {
    pairs.push({
      key: "ROOM_SECRET",
      value: input.secret.trim(),
      secret: true,
      note: "首次加入口令（建议作为加密 Secret 保存）",
    });
  }
  if (input.mode === "group" && input.joinApproval) {
    pairs.push({
      key: "JOIN_APPROVAL",
      value: "true",
      note: "开启群聊管理员审批入群（防止转发邀请链接陌生人直入）",
    });
  }
  if (input.mode === "group" && admins.length > 0) {
    pairs.push({
      key: "ADMIN_FPRS",
      value: admins.join(","),
      note: "可选固定群主 PGP 指纹（留空则首位加入者自动成为群主）",
    });
  }
  if (fprs.length > 0) {
    pairs.push({
      key: "ALLOWED_FPRS",
      value: fprs.join(","),
      note: "可选严格白名单：仅允许列表内 PGP 指纹接入",
    });
  }
  return pairs;
}

export function buildCloudflareCommands(input: DeployConfigInput): string {
  const workerName = (input.workerName?.trim() || sanitizeWorkerName(input.roomName, input.mode)).replace(/[^a-z0-9-]/gi, "-");
  const roomName = (input.roomName.trim() || (input.mode === "dm" ? "密鸽私聊" : "密鸽群聊")).replace(/"/g, '\\"');
  const allowed = (input.allowedFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean).join(",");
  const admins = (input.adminFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean).join(",");
  const extraVars = [
    input.mode === "group" && input.joinApproval ? " --var JOIN_APPROVAL:true" : "",
    input.mode === "group" && admins ? ` --var ADMIN_FPRS:${admins}` : "",
    allowed ? ` --var ALLOWED_FPRS:${allowed}` : "",
  ].join("");

  const lines = [
    "cd pigeon-room/cloudflare",
    "npm install",
    `npx wrangler deploy --name ${workerName} --var ROOM_MODE:${input.mode} --var "ROOM_NAME:${roomName}"${extraVars}`,
  ];
  if (input.secret.trim()) {
    lines.push(
      "# 设置房间加入口令（按提示粘贴上方生成的 ROOM_SECRET）",
      `npx wrangler secret put ROOM_SECRET --name ${workerName}`,
    );
  }
  return lines.join("\n");
}

export function buildVercelEnvBlock(input: DeployConfigInput): string {
  return buildRoomEnvPairs(input)
    .map((p) => `${p.key}=${p.value}`)
    .join("\n");
}

// ---------- Cloudflare Workers 私人中继（推荐默认：1 Worker = 全部私聊 + 无限群聊） ----------

export interface ParsedRelayInvite {
  url: string;
  secret: string;
  name: string;
  /** 可选：邀请人 OpenPGP 指纹（40/64 位小写十六进制，用于接入后一键零信任核验加好友） */
  inviterFpr?: string;
  /** 可选：邀请人 BundleV2 规范 SHA-256 摘要（64 位小写十六进制，用于带外核验防中继掉包） */
  bundleHash?: string;
  /** M-2: 链接显式携带了损坏或不完整的身份字段（如无效短 f 或孤立 bh），调用方须明确提示或要求确认仅连中继 */
  corruptedIdentity?: string;
}

/** 生成可复制或生成二维码分享的私人中继邀请链接（pigeon://relay?...） */
export function buildRelayInvite(opts: {
  url: string;
  secret?: string;
  name?: string;
  inviterFpr?: string;
  bundleHash?: string;
}): string {
  const base = normalizeRoomHttpUrl(opts.url);
  const params = new URLSearchParams();
  params.set("url", base);
  if (opts.secret && opts.secret.trim()) params.set("secret", opts.secret.trim());
  if (opts.name && opts.name.trim()) params.set("name", opts.name.trim());
  let wroteValidFpr = false;
  if (opts.inviterFpr) {
    const cleanFpr = opts.inviterFpr.replace(/\s+/g, "").toLowerCase();
    if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(cleanFpr)) {
      params.set("f", cleanFpr);
      wroteValidFpr = true;
    }
  }
  // M-2: 生成端绝不单独写入无对应有效指纹的孤立 bh
  if (wroteValidFpr && opts.bundleHash) {
    const cleanBh = opts.bundleHash.trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(cleanBh)) {
      params.set("bh", cleanBh);
    }
  }
  return `pigeon://relay?${params.toString()}`;
}

/** 解析私人中继邀请链接（支持 pigeon://relay?... 或直接粘贴 URL） */
export function parseRelayInvite(raw: string): ParsedRelayInvite {
  const text = raw.trim();
  if (!text) throw new Error("请输入中继地址或邀请链接");

  if (/^pigeon:\/\/relay\b/i.test(text)) {
    const qIdx = text.indexOf("?");
    const params = new URLSearchParams(qIdx >= 0 ? text.slice(qIdx + 1) : "");
    const rawUrl = params.get("url");
    if (!rawUrl) throw new Error("中继邀请链接缺少地址（url）");
    const explicit = params.get("inviter")?.replace(/\s+/g, "").toLowerCase();
    if (params.getAll("f").length > 1 || params.getAll("inviter").length > 1 || params.getAll("bh").length > 1 ||
        (explicit && params.has("f") && explicit !== params.get("f")!.toLowerCase())) {
      throw new Error("邀请人信息冲突，请好友重新分享链接");
    }
    const rawFpr = (params.get("f") ?? explicit ?? "").replace(/\s+/g, "").toLowerCase();
    const rawBh = (params.get("bh") ?? "").trim().toLowerCase();
    const inviterFpr = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(rawFpr) ? rawFpr : undefined;
    const bundleHash = inviterFpr && /^[0-9a-f]{64}$/.test(rawBh) ? rawBh : undefined;
    if ((inviterFpr && params.has("bh") && !bundleHash) || (explicit && !inviterFpr))
      throw new Error("邀请人指纹或摘要无效，请好友重新分享链接");
    let corruptedIdentity: string | undefined;
    if (!inviterFpr && (params.has("f") || params.has("bh"))) {
      corruptedIdentity =
        params.has("bh") && !params.has("f")
          ? "邀请链接仅携带防篡改摘要但缺少邀请人指纹，无法核验邀请人身份"
          : "邀请链接中的邀请人指纹或防篡改摘要格式无效，无法核验邀请人身份";
    }
    return {
      url: normalizeRoomHttpUrl(rawUrl),
      secret: (params.get("secret") ?? "").trim(),
      name: (params.get("name") ?? "").trim(),
      ...(inviterFpr ? { inviterFpr } : {}),
      ...(bundleHash ? { bundleHash } : {}),
      ...(corruptedIdentity ? { corruptedIdentity } : {}),
    };
  }

  return {
    url: normalizeRoomHttpUrl(text),
    secret: "",
    name: "",
  };
}

/** 根据中继名称生成合法的 Cloudflare Worker 名称 */
export function sanitizeRelayWorkerName(name: string): string {
  const ascii = name
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return ascii ? `pigeon-relay-${ascii}` : "pigeon-relay";
}

export interface RelayDeployConfigInput {
  relayName: string;
  secret: string;
  allowedFprs?: string[];
  workerName?: string;
}

export function buildRelayEnvPairs(input: RelayDeployConfigInput): EnvPair[] {
  const fprs = (input.allowedFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean);
  const pairs: EnvPair[] = [
    {
      key: "RELAY_NAME",
      value: input.relayName.trim() || "密鸽私人中继",
      note: "连接后在客户端显示的私人中继名称",
    },
  ];
  if (input.secret.trim()) {
    pairs.push({
      key: "RELAY_SECRET",
      value: input.secret.trim(),
      secret: true,
      note: "首次注册口令（建议作为加密 Secret 保存）",
    });
  }
  if (fprs.length > 0) {
    pairs.push({
      key: "ALLOWED_FPRS",
      value: fprs.join(","),
      note: "可选严格白名单：仅允许列表内 PGP 指纹接入",
    });
  }
  return pairs;
}

export function buildRelayEnvBlock(input: RelayDeployConfigInput): string {
  return buildRelayEnvPairs(input)
    .map((p) => `${p.key}=${p.value}`)
    .join("\n");
}

function shellSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export function buildCloudflareRelayCommands(input: RelayDeployConfigInput): string {
  const workerName = (input.workerName?.trim() || sanitizeRelayWorkerName(input.relayName)).replace(/[^a-z0-9-]/gi, "-");
  const relayName = input.relayName.trim() || "密鸽私人中继";
  const allowed = (input.allowedFprs ?? []).map((f) => f.trim().toLowerCase()).filter(Boolean).join(",");
  const extraVars = allowed ? ` --var ${shellSingleQuote(`ALLOWED_FPRS:${allowed}`)}` : "";

  const lines = [
    "cd pigeon-relay/cloudflare",
    "npm install",
    `npx wrangler deploy --name ${workerName} --var ${shellSingleQuote(`RELAY_NAME:${relayName}`)}${extraVars}`,
  ];
  if (input.secret.trim()) {
    lines.push(
      "# 设置私人中继注册口令（按提示粘贴上方生成的 RELAY_SECRET）",
      `npx wrangler secret put RELAY_SECRET --name ${workerName}`,
    );
  }
  return lines.join("\n");
}
