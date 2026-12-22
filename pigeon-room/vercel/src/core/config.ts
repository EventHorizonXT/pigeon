// AUTO-SYNCED from pigeon-room/core/src/config.ts — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/
// 环境变量解析与校验（Cloudflare Workers 与 Vercel 完全共用）
import { RoomError, type RoomConfig, type RoomEnvVars, type RoomMode } from "./types.js";

/** 协议单页同步响应绝对硬上限（1,500,000 B ≈ 1.43 MiB，严格低于 Vercel 4.5 MB 响应上限） */
export const ABSOLUTE_SYNC_MAX_BYTES = 1_500_000;
/** 协议群聊成员数绝对上限 */
export const ABSOLUTE_MAX_MEMBERS = 256;
/** 待审批入群队列上限 */
export const MAX_PENDING_JOINS = 64;
/** 审批决策回执保留时长（24 小时） */
export const PENDING_DECISION_TTL_MS = 24 * 3600 * 1000;

export function normalizeFpr(raw: string): string {
  return raw.replace(/[\s:-]+/g, "").toLowerCase();
}

export function isValidFpr(fpr: string): boolean {
  return /^[0-9a-f]{40}$/.test(fpr) || /^[0-9a-f]{64}$/.test(fpr);
}

function parsePositiveInt(val: string | undefined, fallback: number, min: number, max: number): number {
  if (!val || !val.trim()) return fallback;
  const n = Number.parseInt(val.trim(), 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function parseBoolEnv(val: string | undefined): boolean {
  const raw = (val ?? "").trim().toLowerCase();
  return raw === "true" || raw === "1";
}

function parseFprSet(raw: string | undefined, envName: string): Set<string> | null {
  if (raw === undefined || raw.trim().length === 0) return null;
  // 仅按逗号、分号、换行拆条目，保留单条指纹内的 4 位分组空格（如从 UI 直接复制的指纹）
  const rawEntries = raw
    .split(/[,;\r\n]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (rawEntries.length === 0) {
    throw new RoomError("bad_config", `${envName} 配置为空或仅含分隔符，已拒绝开放房间`, 500);
  }
  const parsed = new Set<string>();
  for (let i = 0; i < rawEntries.length; i += 1) {
    const norm = normalizeFpr(rawEntries[i]);
    if (!isValidFpr(norm)) {
      throw new RoomError(
        "bad_config",
        `${envName} 第 ${i + 1} 条配置无效（应为 40 或 64 位十六进制指纹，多条请用逗号、分号或换行分隔）`,
        500,
      );
    }
    parsed.add(norm);
  }
  return parsed;
}

export function parseRoomConfig(env: RoomEnvVars): RoomConfig {
  const modeRaw = (env.ROOM_MODE ?? "group").trim().toLowerCase();
  const mode: RoomMode = modeRaw === "dm" ? "dm" : "group";

  const roomName = (env.ROOM_NAME ?? "").trim().slice(0, 64) || (mode === "dm" ? "密鸽私聊房间" : "密鸽加密群聊");
  const secretRaw = (env.ROOM_SECRET ?? "").trim();
  const roomSecret = secretRaw.length > 0 ? secretRaw : null;
  const roomIdRaw = (env.ROOM_ID ?? "").trim().slice(0, 128);
  const roomId = roomIdRaw.length > 0 ? roomIdRaw : null;

  const allowedFprs = parseFprSet(env.ALLOWED_FPRS, "ALLOWED_FPRS");
  const adminFprs = parseFprSet(env.ADMIN_FPRS, "ADMIN_FPRS");
  // 仅群聊模式支持管理员审批入群，DM 模式强制关闭以保持双人自动锁房语义不变
  const joinApproval = mode === "group" && parseBoolEnv(env.JOIN_APPROVAL);
  const allowPublicRoom = parseBoolEnv(env.ALLOW_PUBLIC_ROOM);

  // P1-22: 默认 fail-closed —— 必须至少配置 ROOM_SECRET 或 ALLOWED_FPRS，除非显式声明 ALLOW_PUBLIC_ROOM=true
  if (roomSecret === null && allowedFprs === null && !allowPublicRoom) {
    throw new RoomError(
      "bad_config",
      "房间未配置访问控制：请至少设置 ROOM_SECRET 或 ALLOWED_FPRS（若确需公开开放请显式设置 ALLOW_PUBLIC_ROOM=true）",
      500,
    );
  }

  const maxMembers =
    mode === "dm" ? 2 : parsePositiveInt(env.MAX_MEMBERS, 128, 2, ABSOLUTE_MAX_MEMBERS);

  return {
    mode,
    roomName,
    roomSecret,
    roomId,
    allowedFprs,
    joinApproval,
    adminFprs,
    allowPublicRoom,
    maxMembers,
    queueTtlSecs: parsePositiveInt(env.QUEUE_TTL_SECS, 7 * 24 * 3600, 60, 30 * 24 * 3600),
    queueMax: parsePositiveInt(env.QUEUE_MAX, 500, 10, 5000),
    maxQueueBytesPerRecipient: parsePositiveInt(
      env.MAX_QUEUE_BYTES_PER_RECIPIENT,
      16 * 1024 * 1024,
      65536,
      64 * 1024 * 1024,
    ),
    // 默认容量覆盖 128 人群 PQ 密封消息（127 收件人约 230KB）
    maxBlocks: parsePositiveInt(env.MAX_BLOCKS, 512, 1, 2048),
    maxBlockBytes: parsePositiveInt(env.MAX_BLOCK_BYTES, 16384, 256, 65536),
    maxBodyBytes: parsePositiveInt(env.MAX_BODY_BYTES, 2 * 1024 * 1024, 65536, 4 * 1024 * 1024),
    // 分页拉取响应字节硬上限：严格封顶 ABSOLUTE_SYNC_MAX_BYTES（1,500,000 B，P1-20）
    syncMaxBytes: parsePositiveInt(env.SYNC_MAX_BYTES, ABSOLUTE_SYNC_MAX_BYTES, 65536, ABSOLUTE_SYNC_MAX_BYTES),
    nonceTtlSecs: 120,
    presenceTtlSecs: 45,
  };
}
