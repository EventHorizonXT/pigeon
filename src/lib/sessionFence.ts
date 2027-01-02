// 活跃会话写栅栏（NEW8-P1-01）：
// 每次成功解锁/新建/恢复身份分配唯一单调令牌；锁屏或 StoreProvider 卸载立即吊销。
// 在锁屏后（尚未重新解锁）或已重解锁进入新会话时，任何携带旧令牌的滞后附件/日志写入均会在落盘前被拒绝。

let nextWriteSessionSeq = 0;
const activeWriteSessions = new Set<number>();

export function beginActiveWriteSession(): number {
  nextWriteSessionSeq += 1;
  const token = nextWriteSessionSeq;
  activeWriteSessions.add(token);
  return token;
}

export function endActiveWriteSession(token?: number | null): void {
  if (typeof token === "number") {
    activeWriteSessions.delete(token);
  }
}

export function isActiveWriteSession(token?: number | null): boolean {
  return typeof token === "number" && activeWriteSessions.has(token);
}

export function hasAnyActiveWriteSession(): boolean {
  return activeWriteSessions.size > 0;
}

export function assertActiveWriteSession(expectedToken?: number): void {
  if (typeof expectedToken !== "number") return;
  if (!activeWriteSessions.has(expectedToken)) {
    throw new Error("会话已锁定或已切换，过时写入已中止");
  }
}

export function assertRequiredWriteSession(expectedToken?: number): void {
  if (typeof expectedToken !== "number") {
    throw new Error("缺少活跃写会话令牌，破坏性写入已拒绝");
  }
  if (!activeWriteSessions.has(expectedToken)) {
    throw new Error("会话已锁定或已切换，过时写入已中止");
  }
}
