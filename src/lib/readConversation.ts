import { tauri, type MessagePageOptions } from "./db";
import type { IdentitySessionController } from "./identitySession";
import { compareMessagesChronologically } from "./messageOrdering";
import type { Message } from "./types";

// 每次写片前仅查原消息。维护可能刚提交了新代次，重试仍须使用原解锁会话和主键范围。
export async function readFetchMessage(
  scope: number | string,
  id: number,
  session: IdentitySessionController,
): Promise<Message[]> {
  if (!Number.isSafeInteger(id) || id <= 0) return [];
  const { startEpoch, writeToken, wsEpoch } = session.snapshotGuard();
  if (writeToken === null) throw new Error("会话已锁定");
  const current = () => session.isSameSession(startEpoch, writeToken);
  return session.withSameSessionEpochRetry(startEpoch, writeToken, wsEpoch, async (expectedEpoch) => {
    const options = { afterId: id - 1, maxId: id, limit: 1, expectedEpoch, expectedSessionToken: writeToken };
    const page = typeof scope === "string"
      ? await tauri.messagesListByGroupPage(scope, options)
      : await tauri.messagesListPage(scope, options);
    if (!current()) throw new Error("会话已切换");
    if (expectedEpoch && page.workspaceEpoch !== expectedEpoch) throw new Error("工作区代次已变更");
    return page.items;
  }, current);
}

// 存储按主键分页，展示及迁移依赖时间顺序。每批解密后释放密文，
// 直到全会话成功才交给调用方，避免用不完整的附件引用执行删除。
export async function readConversation(
  key: number | string | null,
  guard: { epoch: string; token: number | null; check: () => void },
  decode: (page: Message[]) => Promise<Message[]>,
): Promise<Message[]> {
  const options: MessagePageOptions = {
    limit: 256,
    expectedEpoch: guard.epoch || undefined,
    expectedSessionToken: guard.token ?? undefined,
  };
  const messages: Message[] = [];
  while (true) {
    guard.check();
    const page = typeof key === "string"
      ? await tauri.messagesListByGroupPage(key, options)
      : await tauri.messagesListPage(key, options);
    guard.check();
    if (
      (options.expectedEpoch !== undefined && page.workspaceEpoch !== options.expectedEpoch) ||
      (options.maxId !== undefined && page.maxId !== options.maxId)
    ) throw new Error("读取消息时工作区或分页范围已改变");
    const decoded = await decode(page.items);
    guard.check();
    messages.push(...decoded);
    if (!page.hasMore) return messages.sort(compareMessagesChronologically);
    const cursor = page.nextAfterId;
    if (cursor === null || cursor !== page.items[page.items.length - 1]?.id ||
        (options.afterId != null && cursor <= options.afterId) || cursor > page.maxId) {
      throw new Error("消息分页游标无效");
    }
    options.afterId = cursor;
    options.expectedEpoch = page.workspaceEpoch;
    options.maxId = page.maxId;
  }
}
