// 零明文系统通知：OS 通知永远只展示固定泛化标题与正文，绝不包含明文、发送者昵称或文件名。
import { inTauri } from "./db";

export const GENERIC_NOTIFICATION_TITLE = "密鸽";
export const GENERIC_NOTIFICATION_BODY = "收到一条新的加密消息";
const DEFAULT_DEBOUNCE_MS = 2000;

const lastSentByConv = new Map<string, number>();

export type LocalNotificationSender = (title: string, body: string) => Promise<boolean>;

export interface ZeroPlaintextNotificationOptions {
  /** 会话级去抖键（仅用于本机内存节流，绝不写入系统通知） */
  convKey: string;
  /** 本机设置：是否开启零明文消息通知 */
  enabled: boolean;
  /** 仅解锁状态下允许弹出 */
  unlocked: boolean;
  /** 当前会话是否已在活跃前台打开（若非活跃会话或页面处于后台/失焦则触发通知） */
  isActiveOpen: boolean;
  /** 可选：测试注入的发送器 */
  nativeSend?: LocalNotificationSender;
  /** 可选：测试注入的当前时间戳 */
  nowMs?: number;
  debounceMs?: number;
}

export function resetNotificationDebounceForTests(): void {
  lastSentByConv.clear();
}

export function shouldTriggerNotification(opts: {
  enabled: boolean;
  unlocked: boolean;
  isActiveOpen: boolean;
  documentHidden?: boolean;
  documentFocused?: boolean;
}): boolean {
  if (!opts.enabled || !opts.unlocked) return false;
  const hidden =
    opts.documentHidden ?? (typeof document !== "undefined" ? Boolean(document.hidden) : false);
  const focused =
    opts.documentFocused ??
    (typeof document !== "undefined" && typeof document.hasFocus === "function"
      ? document.hasFocus()
      : true);
  if (hidden || !focused) return true;
  return !opts.isActiveOpen;
}

async function sendViaWebNotification(): Promise<boolean> {
  if (typeof window === "undefined" || typeof Notification === "undefined") {
    return false;
  }
  try {
    let permission: NotificationPermission = Notification.permission;
    if (permission === "default" && typeof Notification.requestPermission === "function") {
      permission = await Notification.requestPermission();
    }
    if (permission !== "granted") return false;
    new Notification(GENERIC_NOTIFICATION_TITLE, {
      body: GENERIC_NOTIFICATION_BODY,
      tag: "pigeon-encrypted-message",
      silent: false,
    });
    return true;
  } catch {
    return false;
  }
}

export async function notifyNewEncryptedMessage(
  opts: ZeroPlaintextNotificationOptions,
): Promise<boolean> {
  if (
    !shouldTriggerNotification({
      enabled: opts.enabled,
      unlocked: opts.unlocked,
      isActiveOpen: opts.isActiveOpen,
    })
  ) {
    return false;
  }

  const now = opts.nowMs ?? Date.now();
  const debounceMs = opts.debounceMs ?? DEFAULT_DEBOUNCE_MS;
  const last = lastSentByConv.get(opts.convKey);
  if (last !== undefined && now - last < debounceMs) {
    return false;
  }
  lastSentByConv.set(opts.convKey, now);
  if (lastSentByConv.size > 256) {
    const oldest = lastSentByConv.keys().next().value;
    if (oldest !== undefined) lastSentByConv.delete(oldest);
  }

  try {
    if (opts.nativeSend) {
      return await opts.nativeSend(GENERIC_NOTIFICATION_TITLE, GENERIC_NOTIFICATION_BODY);
    }
    if (inTauri()) {
      const { tauri } = await import("./db");
      return await tauri.sendLocalNotification(
        GENERIC_NOTIFICATION_TITLE,
        GENERIC_NOTIFICATION_BODY,
      );
    }
    return await sendViaWebNotification();
  } catch {
    return false;
  }
}
