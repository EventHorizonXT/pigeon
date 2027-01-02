import type { Message, MessageChannel } from "./types";

/** 四端（Rust SQLite / Web IndexedDB / Demo Mock / Test MockTauriDb）共享的确定性事务回滚错误前缀 */
export const REPLACE_ROLLED_BACK_PREFIX = "[REPLACE_ROLLED_BACK]";

export const VALID_MESSAGE_CHANNELS: readonly MessageChannel[] = ["relay", "room", "offline"] as const;

export const VALID_MESSAGE_STATUSES: readonly Message["status"][] = [
  "local",
  "sending",
  "sent",
  "queued",
  "read",
  "partial",
  "failed",
] as const;

export const VALID_REPLACEABLE_OLD_STATUSES: readonly Message["status"][] = [
  "failed",
  "local",
  "partial",
] as const;

export const VALID_REPLACEMENT_TARGET_STATUSES: readonly Message["status"][] = [
  "sending",
  "local",
] as const;

export function isValidMessageChannel(value: unknown): value is MessageChannel {
  return value === "relay" || value === "room" || value === "offline";
}

export function isValidMessageStatus(value: unknown): value is Message["status"] {
  return (
    value === "local" ||
    value === "sending" ||
    value === "sent" ||
    value === "queued" ||
    value === "read" ||
    value === "partial" ||
    value === "failed"
  );
}

export function normalizeMessageChannelStrict(
  raw: unknown,
): { ok: true; channel: MessageChannel | null } | { ok: false; reason: "invalid_channel" } {
  if (raw === null || raw === undefined) {
    return { ok: true, channel: null };
  }
  if (typeof raw !== "string") {
    return { ok: false, reason: "invalid_channel" };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, channel: null };
  }
  if (!isValidMessageChannel(trimmed)) {
    return { ok: false, reason: "invalid_channel" };
  }
  return { ok: true, channel: trimmed };
}

export function normalizeMessageEndpointId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/** R8 Section 3: 与 Rust Option<String> 反序列化严格对称——仅接受 null/undefined/string，拒绝数字/对象/布尔等非法类型 */
export function normalizeMessageEndpointIdStrict(
  raw: unknown,
): { ok: true; endpointId: string | null } | { ok: false; reason: "invalid_endpoint_id" } {
  if (raw === null || raw === undefined) {
    return { ok: true, endpointId: null };
  }
  if (typeof raw !== "string") {
    return { ok: false, reason: "invalid_endpoint_id" };
  }
  const trimmed = raw.trim();
  return { ok: true, endpointId: trimmed.length > 0 ? trimmed : null };
}

export function validateAllowedOldStatuses(
  raw: unknown,
): { ok: true; statuses: Message["status"][] } | { ok: false; reason: "invalid_allowed_statuses" } {
  if (!Array.isArray(raw) || raw.length === 0) {
    return { ok: false, reason: "invalid_allowed_statuses" };
  }
  const statuses: Message["status"][] = [];
  for (const item of raw) {
    if (item !== "failed" && item !== "local" && item !== "partial") {
      return { ok: false, reason: "invalid_allowed_statuses" };
    }
    statuses.push(item);
  }
  return { ok: true, statuses };
}

export function validateReplacementChannelStatusPair(
  channel: MessageChannel | null,
  status: Message["status"],
): { ok: true } | { ok: false; reason: "invalid_channel_status_pair" } {
  if (status === "sending") {
    return channel === "relay" || channel === "room"
      ? { ok: true }
      : { ok: false, reason: "invalid_channel_status_pair" };
  }
  if (status === "local") {
    return channel === "offline" || channel === null
      ? { ok: true }
      : { ok: false, reason: "invalid_channel_status_pair" };
  }
  return { ok: false, reason: "invalid_channel_status_pair" };
}

export type MessageAddContractErrorReason =
  | "invalid_direction"
  | "invalid_channel"
  | "invalid_status"
  | "invalid_endpoint_id"
  | "invalid_endpoint_for_channel"
  | "invalid_channel_status_pair";

/** R6-10: 四端（Rust SQLite / Web IndexedDB / Demo Mock / Test MockTauriDb）共享的 message_add 显式契约校验。
 *  显式保留合法入站 local+relay/room/offline/null，拒绝非法枚举、非 room 带 endpointId、非法入站状态及非法出站 (channel, status) 配对。 */
export function validateMessageAddContract(params: {
  direction: unknown;
  channel: unknown;
  status: unknown;
  endpointId: unknown;
}):
  | {
      ok: true;
      direction: "in" | "out";
      channel: MessageChannel | null;
      status: Message["status"];
      endpointId: string | null;
    }
  | { ok: false; reason: MessageAddContractErrorReason; message: string } {
  if (params.direction !== "in" && params.direction !== "out") {
    return { ok: false, reason: "invalid_direction", message: `无效的消息方向: ${String(params.direction)}` };
  }
  const chRes = normalizeMessageChannelStrict(params.channel);
  if (!chRes.ok) {
    return { ok: false, reason: "invalid_channel", message: `无效的消息通道: ${String(params.channel)}` };
  }
  if (!isValidMessageStatus(params.status)) {
    return { ok: false, reason: "invalid_status", message: `无效的消息状态: ${String(params.status)}` };
  }
  const epRes = normalizeMessageEndpointIdStrict(params.endpointId);
  if (!epRes.ok) {
    return {
      ok: false,
      reason: "invalid_endpoint_id",
      message: `无效的 endpointId 类型: ${typeof params.endpointId}`,
    };
  }
  const normEp = epRes.endpointId;
  if (chRes.channel !== "room" && normEp !== null) {
    return {
      ok: false,
      reason: "invalid_endpoint_for_channel",
      message: `非 room 通道禁止写入非空 endpointId: channel=${String(chRes.channel)}`,
    };
  }
  if (params.direction === "out") {
    if (
      (chRes.channel === "offline" || chRes.channel === null) &&
      (params.status === "sending" || params.status === "queued")
    ) {
      return {
        ok: false,
        reason: "invalid_channel_status_pair",
        message: `非法的出站通道与状态配对: channel=${String(chRes.channel)}, status=${params.status}`,
      };
    }
  } else {
    if (params.status !== "local" && params.status !== "sent" && params.status !== "read") {
      return {
        ok: false,
        reason: "invalid_channel_status_pair",
        message: `入站消息不允许状态: ${params.status}`,
      };
    }
  }
  return {
    ok: true,
    direction: params.direction,
    channel: chRes.channel,
    status: params.status,
    endpointId: normEp,
  };
}

export function isOutgoingStatusDowngrade(
  currentStatus: Message["status"],
  nextStatus: Message["status"],
): boolean {
  if (currentStatus === "read") {
    return nextStatus !== "read";
  }
  if (currentStatus === "sent") {
    return (
      nextStatus === "sending" ||
      nextStatus === "queued" ||
      nextStatus === "partial" ||
      nextStatus === "failed" ||
      nextStatus === "local"
    );
  }
  if (currentStatus === "queued") {
    return (
      nextStatus === "sending" ||
      nextStatus === "partial" ||
      nextStatus === "failed" ||
      nextStatus === "local"
    );
  }
  return false;
}
