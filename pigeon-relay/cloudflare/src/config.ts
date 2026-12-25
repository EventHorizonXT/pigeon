// 环境变量解析与严格校验（默认 fail-closed，与 pigeon-room/core 保持一致）

export class RelayError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly extra?: Record<string, unknown>;

  constructor(code: string, message: string, httpStatus = 400, extra?: Record<string, unknown>) {
    super(message);
    this.name = "RelayError";
    this.code = code;
    this.httpStatus = httpStatus;
    this.extra = extra;
  }
}

export interface RelayEnvVars {
  RELAY_NAME?: string;
  RELAY_SECRET?: string;
  ALLOWED_FPRS?: string;
  ALLOW_PUBLIC_RELAY?: string;
  ALLOW_DIRECTORY?: string;
  QUEUE_TTL_SECS?: string;
  QUEUE_MAX?: string;
  MAX_QUEUE_BYTES_PER_RECIPIENT?: string;
  MAX_BLOCKS?: string;
  MAX_BLOCK_BYTES?: string;
  MAX_GROUP_MEMBERS?: string;
  BLOB_MAX_BYTES?: string;
  BLOB_MAX_TOTAL_BYTES?: string;
  BLOB_TTL_SECS?: string;
}

export interface RelayConfig {
  serverName: string;
  relaySecret: string | null;
  allowedFprs: Set<string> | null;
  allowPublicRelay: boolean;
  allowDirectory: boolean;
  queueTtlSecs: number;
  queueMax: number;
  maxQueueBytesPerRecipient: number;
  maxBlocks: number;
  maxBlockBytes: number;
  maxGroupMembers: number;
  blobMaxBytes: number;
  blobMaxTotalBytes: number;
  blobTtlSecs: number;
  nonceTtlSecs: number;
  maxFrameBytes: number;
}

export function normalizeFpr(raw: string): string {
  return raw.replace(/[\s:-]+/g, "").toLowerCase();
}

export function isValidFpr(fpr: string): boolean {
  return /^[0-9a-f]{40}$/.test(fpr) || /^[0-9a-f]{64}$/.test(fpr);
}

export const MAX_DEVICES_PER_ACCOUNT = 16;

export function isValidDeviceId(raw: string): boolean {
  return /^[a-zA-Z0-9_-]{8,64}$/.test(raw);
}

export function sanitizeDeviceName(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ")
    .trim();
  return [...cleaned].slice(0, 64).join("");
}

function parseBoundedInt(val: string | undefined, fallback: number, min: number, max: number): number {
  if (!val || !val.trim()) return fallback;
  const n = Number.parseInt(val.trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function parseBoolEnv(val: string | undefined): boolean {
  const raw = (val ?? "").trim().toLowerCase();
  return raw === "true" || raw === "1";
}

function parseOptionalStrictBoolEnv(val: string | undefined, envName: string): boolean | undefined {
  if (val === undefined) return undefined;
  const raw = val.trim().toLowerCase();
  if (raw === "true" || raw === "1") return true;
  if (raw === "false" || raw === "0") return false;
  throw new RelayError("bad_config", `${envName} 配置无效（仅允许 true、false、1 或 0）`, 500);
}

function parseFprSet(raw: string | undefined, envName: string): Set<string> | null {
  if (raw === undefined || raw.trim().length === 0) return null;
  // 按逗号、分号或换行拆分条目，保留单条指纹内的 4 位分组空格
  const rawEntries = raw
    .split(/[,;\r\n]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (rawEntries.length === 0) {
    throw new RelayError("bad_config", `${envName} 配置为空或仅含分隔符，已拒绝开放中继`, 500);
  }
  const parsed = new Set<string>();
  for (let i = 0; i < rawEntries.length; i += 1) {
    const norm = normalizeFpr(rawEntries[i]);
    if (!isValidFpr(norm)) {
      throw new RelayError(
        "bad_config",
        `${envName} 第 ${i + 1} 条配置无效（应为 40 或 64 位十六进制指纹，多条请用逗号、分号或换行分隔）`,
        500,
      );
    }
    parsed.add(norm);
  }
  return parsed;
}

export function parseRelayConfig(env: RelayEnvVars): RelayConfig {
  const serverName = (env.RELAY_NAME ?? "").trim().slice(0, 64) || "密鸽私人中继";
  const secretRaw = (env.RELAY_SECRET ?? "").trim();
  const relaySecret = secretRaw.length > 0 ? secretRaw : null;
  const allowedFprs = parseFprSet(env.ALLOWED_FPRS, "ALLOWED_FPRS");
  const allowPublicRelay = parseBoolEnv(env.ALLOW_PUBLIC_RELAY);

  // 默认 fail-closed：必须至少配置 RELAY_SECRET 或 ALLOWED_FPRS，除非显式开启 ALLOW_PUBLIC_RELAY=true
  if (relaySecret === null && allowedFprs === null && !allowPublicRelay) {
    throw new RelayError(
      "bad_config",
      "私人中继未配置访问控制：请至少设置 RELAY_SECRET 或 ALLOWED_FPRS（若确需公开开放请显式设置 ALLOW_PUBLIC_RELAY=true）",
      500,
    );
  }

  // 私人中继（配置了口令或白名单）默认开启成员目录；公开开放中继默认关闭，需显式设置 ALLOW_DIRECTORY=true
  const hasAccessControl = relaySecret !== null || allowedFprs !== null;
  const allowDirectory = parseOptionalStrictBoolEnv(env.ALLOW_DIRECTORY, "ALLOW_DIRECTORY") ?? hasAccessControl;

  return {
    serverName,
    relaySecret,
    allowedFprs,
    allowPublicRelay,
    allowDirectory,
    queueTtlSecs: parseBoundedInt(env.QUEUE_TTL_SECS, 7 * 24 * 3600, 60, 30 * 24 * 3600),
    queueMax: parseBoundedInt(env.QUEUE_MAX, 2000, 10, 10000),
    maxQueueBytesPerRecipient: parseBoundedInt(
      env.MAX_QUEUE_BYTES_PER_RECIPIENT,
      64 * 1024 * 1024,
      65536,
      256 * 1024 * 1024,
    ),
    maxBlocks: parseBoundedInt(env.MAX_BLOCKS, 512, 1, 2048),
    maxBlockBytes: parseBoundedInt(env.MAX_BLOCK_BYTES, 16384, 256, 65536),
    maxGroupMembers: parseBoundedInt(env.MAX_GROUP_MEMBERS, 128, 2, 256),
    blobMaxBytes: parseBoundedInt(env.BLOB_MAX_BYTES, 50 * 1024 * 1024, 65536, 100 * 1024 * 1024),
    blobMaxTotalBytes: parseBoundedInt(
      env.BLOB_MAX_TOTAL_BYTES,
      8 * 1024 * 1024 * 1024,
      1024 * 1024,
      100 * 1024 * 1024 * 1024,
    ),
    blobTtlSecs: parseBoundedInt(env.BLOB_TTL_SECS, 7 * 24 * 3600, 300, 30 * 24 * 3600),
    nonceTtlSecs: 120,
    maxFrameBytes: 2 * 1024 * 1024,
  };
}
