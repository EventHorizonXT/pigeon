// 动作与普通文本使用同一端到端加密、签名、去重和历史同步路径。只投影 UI，不改写附件描述符。
import { ATTACHMENT_MESSAGE_PREFIX, parseAttachmentMessage } from "./fileTransfer";
import { isLocalEncryptedString } from "./localCrypto";
import type { Message } from "./types";

export const ACTION_PREFIX = "PIGEON_ACTION_V1:";
export const REACTIONS = ["👍", "❤️", "😂", "😮", "😢", "🙏"] as const;
export type Reaction = typeof REACTIONS[number];
export type ActionTarget = { targetMsgId: string; targetSender: string };
export type MessageAction = ActionTarget & (
  | { type: "reply" | "edit"; text: string }
  | { type: "recall" }
  | { type: "reaction"; emoji: Reaction; active: boolean }
);
export type PendingActionItem = Pick<Message, "id" | "status" | "blocks"> & {
  actionType: Exclude<MessageAction["type"], "reply">;
  text?: string;
  emoji?: Reaction;
};
export type ActionDisplay = {
  reply?: { id?: number; preview: string };
  edited?: boolean;
  recalled?: boolean;
  /** 本机静态正文尚未成功解密（如密钥暂不可用或密文损坏），严禁走普通编辑/替换/重试或被动作目标引用 */
  undecrypted?: boolean;
  reactions?: { emoji: Reaction; count: number; mine: boolean }[];
  pendingActions?: PendingActionItem[];
};

const FPR = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const ID = /^[a-zA-Z0-9_.:-]{1,128}$/;
const MAX_SIZE = 64 * 1024;
export const isActionEnvelope = (body: string) => body.trimStart().startsWith("PIGEON_ACTION_");
export function validActionText(text: unknown): text is string {
  return typeof text === "string" && text.length <= 32000 && !!text.trim() &&
    !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text) &&
    !text.includes("PIGEON_ACTION_") && !text.includes(ATTACHMENT_MESSAGE_PREFIX);
}

/** 统一守卫：判断某条消息行是否为本机未解密行（按 ID 集合、投影标记或密文前缀识别）。 */
export function isUndecryptedMessage(
  m: Pick<Message, "id" | "body" | "actions">,
  undecryptedIds?: ReadonlySet<number>,
): boolean {
  return Boolean(m.actions?.undecrypted || undecryptedIds?.has(m.id) || isLocalEncryptedString(m.body));
}

// 白名单重建并要求规范编码，拒绝重复键、附加属性、嵌套值和未知版本。
function canonical(action: MessageAction): string {
  const { type, targetMsgId, targetSender } = action;
  if (typeof targetMsgId !== "string" || !ID.test(targetMsgId) ||
      typeof targetSender !== "string" || !FPR.test(targetSender)) return "";
  const base = { type, targetMsgId, targetSender };
  switch (action.type) {
    case "edit":
    case "reply":
      return validActionText(action.text) ? JSON.stringify({ ...base, text: action.text }) : "";
    case "recall":
      return JSON.stringify(base);
    case "reaction":
      return REACTIONS.includes(action.emoji) && typeof action.active === "boolean"
        ? JSON.stringify({ ...base, emoji: action.emoji, active: action.active }) : "";
    default:
      return "";
  }
}

export function encodeMessageAction(action: MessageAction): string {
  const json = canonical(action);
  if (!json || json.length + ACTION_PREFIX.length > MAX_SIZE) throw new Error("消息操作无效或内容过长，请检查后重试");
  return ACTION_PREFIX + json;
}

export function parseMessageAction(body: unknown): MessageAction | null {
  if (typeof body !== "string" || body.length > MAX_SIZE || !body.startsWith(ACTION_PREFIX)) return null;
  const json = body.slice(ACTION_PREFIX.length);
  try {
    const value = JSON.parse(json);
    return value && typeof value === "object" && canonical(value) === json ? value : null;
  } catch {
    return null;
  }
}

export function isControlMessage(body: string): boolean {
  return isActionEnvelope(body) && parseMessageAction(body)?.type !== "reply";
}

/** 提取可编辑/替换的正文与可选回复目标；未解密行、附件行与控制动作行均返回 null。 */
export function extractEditableText(
  rawBody: string,
): { text: string; replyTarget: ActionTarget | null } | null {
  if (isLocalEncryptedString(rawBody) || rawBody.startsWith(ATTACHMENT_MESSAGE_PREFIX)) return null;
  if (isActionEnvelope(rawBody)) {
    const act = parseMessageAction(rawBody);
    if (act?.type === "reply") {
      return { text: act.text, replyTarget: { targetMsgId: act.targetMsgId, targetSender: act.targetSender } };
    }
    return null;
  }
  return { text: rawBody, replyTarget: null };
}

export function actionTarget(m: Message, undecryptedIds?: ReadonlySet<number>): ActionTarget | null {
  if (isUndecryptedMessage(m, undecryptedIds)) return null;
  const targetSender = m.senderFpr?.toLowerCase() ?? "";
  return m.signatureOk && FPR.test(targetSender) && ID.test(m.msgId)
    ? { targetSender, targetMsgId: m.msgId } : null;
}

export function messagePreview(m: Message): string {
  if (m.actions?.recalled) return "已撤回";
  if (isUndecryptedMessage(m)) return "加密消息（暂无法解密）";
  const att = parseAttachmentMessage(m.body);
  return (att ? "附件 · " + att.name : m.body).replace(/\s+/g, " ").slice(0, 100);
}

export const localMessageKey = (m: Message) => JSON.stringify([m.id, m.msgId, m.senderFpr, m.groupId, m.contactId]);

/** R4-3: 统一归一化 endpointId（去除前后空白，空串归一为 null）。 */
export function normalizeEndpointId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/** R4-7 & Section 3: 严格校验并规范化本机隐藏消息五元组键 [id, msgId, senderFpr, groupId, contactId]，非法或无归属垃圾项一律返回 null。 */
export function normalizeLocalMessageKey(raw: string): string | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length !== 5) return null;
  const [id, msgId, senderFpr, groupId, contactId] = parsed;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id < 0) return null;
  if (typeof msgId !== "string") return null;
  if (id === 0 && !msgId.trim()) return null;
  if (senderFpr !== null && (typeof senderFpr !== "string" || !senderFpr.trim())) return null;
  if (groupId !== null && (typeof groupId !== "string" || !groupId.trim())) return null;
  if (
    contactId !== null &&
    (typeof contactId !== "number" || !Number.isSafeInteger(contactId) || contactId <= 0)
  ) {
    return null;
  }
  // 必须严格归属于单一会话（私聊 contactId 或群聊 groupId 恰有其一），禁止无归属或双归属垃圾五元组
  if ((groupId === null && contactId === null) || (groupId !== null && contactId !== null)) return null;
  return JSON.stringify([id, msgId, senderFpr, groupId, contactId]);
}

/** R6-1: 严格按通道枚举值全等隔离（严禁将 offline / null / relay 等非 room 通道互相视为兼容）。
 *  - 当 requireExplicitChannel === true（所有在线派生控制、回复、重试、替换）：双方均必须为非空显式通道且完全相等；
 *  - 当 requireExplicitChannel === false（默认只读历史投影）：显式通道仅与同一显式通道相等，绝不与 null 或其他通道混匹配；
 *    仅在历史遗留双方均为 null 时保留静态只读兼容。 */
export function channelsCompatibleForControl(
  originalChannel: Message["channel"],
  actionChannel: Message["channel"],
  opts?: { requireExplicitChannel?: boolean },
): boolean {
  const a = originalChannel ?? null;
  const b = actionChannel ?? null;
  if (opts?.requireExplicitChannel) {
    if (a === null || b === null) return false;
    return a === b;
  }
  if (a === "relay" || a === "room" || a === "offline") {
    return a === b;
  }
  return b === null;
}

/** R5-1 & R6-1: 确定性通道与独立房间端点归属匹配（绝不依赖当前剩余房间数动态翻转）：
 *  - 非 room 通道必须严格按枚举全等（禁止 offline/null/relay 互认）；
 *  - room 通道中只要任一方带有显式 endpointId，另一方必须精确相等；
 *  - 当 requireExplicitChannel === true（在线控制/回复/重试）时，非空通道为必备条件，且 room 通道双方均必须具备非空且相等的 endpointId。 */
export function endpointsCompatibleForControl(
  original: Pick<Message, "channel" | "endpointId">,
  action: Pick<Message, "channel" | "endpointId">,
  _hasMultipleRoomEndpoints = false,
  opts?: { requireExplicitChannel?: boolean },
): boolean {
  if (!channelsCompatibleForControl(original.channel, action.channel, opts)) return false;
  if ((original.channel ?? null) !== "room") return true;
  const origEp = normalizeEndpointId(original.endpointId);
  const actEp = normalizeEndpointId(action.endpointId);
  if (opts?.requireExplicitChannel) {
    return origEp !== null && actEp !== null && origEp === actEp;
  }
  if (origEp || actEp) return origEp === actEp;
  return true;
}

/** R4-6: 未确认完全交付的出站控制动作（local / sending / failed / partial），不得在历史同步中伪装为已生效事实。 */
export function isUnconfirmedOutboundControl(m: Pick<Message, "direction" | "status" | "body">): boolean {
  return (
    m.direction === "out" &&
    isControlMessage(m.body) &&
    (m.status === "local" || m.status === "sending" || m.status === "failed" || m.status === "partial")
  );
}

/** 判断控制动作行在投影规则下是否已确认生效（入站验签即生效，出站仅 sent/queued/read 视为已确认）。 */
export function isConfirmedControlRow(row: Pick<Message, "direction" | "status" | "signatureOk" | "body">): boolean {
  if (!row.signatureOk || !isControlMessage(row.body)) return false;
  if (row.direction === "out") {
    return row.status === "sent" || row.status === "queued" || row.status === "read";
  }
  return true;
}

function compareControlOrder(
  a: Pick<Message, "createdAt" | "msgId">,
  b: Pick<Message, "createdAt" | "msgId">,
): number {
  return a.createdAt - b.createdAt || (a.msgId < b.msgId ? -1 : a.msgId > b.msgId ? 1 : 0);
}

function resolveRowSender(row: Pick<Message, "senderFpr" | "direction">, me: string): string {
  return row.senderFpr?.toLowerCase() ?? (row.direction === "out" ? me.toLowerCase() : "");
}

/** 仅对已送达/已排队/已读的己方已解密文本/回复消息开放远程 edit 叠层；失败、仅本机生成或未解密行严禁远程编辑。 */
export function isOriginalEligibleForRemoteEdit(
  m: Pick<Message, "id" | "direction" | "status" | "body" | "actions">,
  undecryptedIds?: ReadonlySet<number>,
): boolean {
  if (
    isUndecryptedMessage(m, undecryptedIds) ||
    m.actions?.recalled ||
    m.body.startsWith(ATTACHMENT_MESSAGE_PREFIX) ||
    isControlMessage(m.body) ||
    m.direction !== "out"
  ) {
    return false;
  }
  return m.status === "sent" || m.status === "queued" || m.status === "read";
}

/** 失败或仅本机生成的己方已解密文本/回复消息允许以新内容重新生成/发送并原子替换旧项，确保仅存在单一可交付版本。 */
export function isOriginalEligibleForReplaceEdit(
  m: Pick<Message, "id" | "direction" | "status" | "body" | "actions">,
  undecryptedIds?: ReadonlySet<number>,
): boolean {
  if (
    isUndecryptedMessage(m, undecryptedIds) ||
    m.actions?.recalled ||
    m.body.startsWith(ATTACHMENT_MESSAGE_PREFIX) ||
    isControlMessage(m.body) ||
    m.direction !== "out"
  ) {
    return false;
  }
  return m.status === "failed" || m.status === "local";
}

/** 与 projectConversation 同源的“目标原消息是否已被已确认的同通道/同端点 edit/recall 取代”判定。 */
export function hasConfirmedSupersedingControl(
  rows: Message[],
  original: Message,
  me: string,
  undecryptedIds?: ReadonlySet<number>,
  hasMultipleRoomEndpoints = false,
): { superseded: boolean; recalled: boolean; edited: boolean } {
  const origSender = resolveRowSender(original, me);
  if (!FPR.test(origSender) || !original.msgId) {
    return { superseded: false, recalled: false, edited: false };
  }
  let recalled = false;
  let edited = false;
  for (const other of rows) {
    if (other.id === original.id) continue;
    if (isUndecryptedMessage(other, undecryptedIds) || !isConfirmedControlRow(other)) continue;
    if (other.groupId !== original.groupId || other.contactId !== original.contactId) continue;
    if (!endpointsCompatibleForControl(original, other, hasMultipleRoomEndpoints)) continue;
    const act = parseMessageAction(other.body);
    if (!act || (act.type !== "edit" && act.type !== "recall")) continue;
    const actor = other.senderFpr?.toLowerCase() ?? "";
    if (!FPR.test(actor) || actor !== origSender) continue;
    if (act.targetMsgId !== original.msgId || act.targetSender.toLowerCase() !== origSender) continue;
    if (act.type === "recall") {
      recalled = true;
    } else if (
      act.type === "edit" &&
      !original.body.startsWith(ATTACHMENT_MESSAGE_PREFIX) &&
      !(
        original.direction === "out" &&
        (original.status === "sending" || original.status === "failed" || original.status === "local")
      )
    ) {
      edited = true;
    }
  }
  return { superseded: recalled || edited, recalled, edited };
}

/** 与 projectConversation 同源的目标原消息查找与远程控制资格校验（私聊/群聊共享）。 */
export function validateRemoteControlTarget(
  rows: Message[],
  action: Exclude<MessageAction, { type: "reply" }>,
  actorFpr: string,
  conv: { contactId: number | null; groupId: string | null },
  undecryptedIds?: ReadonlySet<number>,
  hasMultipleRoomEndpoints = false,
): { ok: true; original: Message } | { ok: false; reason: string } {
  const normActor = actorFpr.toLowerCase();
  const normTargetSender = action.targetSender.toLowerCase();
  if (!FPR.test(normActor) || !FPR.test(normTargetSender)) {
    return { ok: false, reason: "消息操作身份指纹无效" };
  }
  const original = rows.find(
    (m) =>
      m.contactId === conv.contactId &&
      m.groupId === conv.groupId &&
      m.msgId === action.targetMsgId &&
      !isControlMessage(m.body) &&
      resolveRowSender(m, normActor) === normTargetSender,
  );
  if (!original) {
    return { ok: false, reason: "原消息不存在或已被移除，无法执行该操作" };
  }
  if (isUndecryptedMessage(original, undecryptedIds)) {
    return { ok: false, reason: "原消息尚未成功解密，禁止执行编辑、撤回或回应操作" };
  }
  if ((action.type === "edit" || action.type === "recall") && normActor !== normTargetSender) {
    return { ok: false, reason: "只能编辑或撤回自己发送的消息" };
  }
  const state = hasConfirmedSupersedingControl(rows, original, normActor, undecryptedIds, hasMultipleRoomEndpoints);
  if (state.recalled || original.actions?.recalled) {
    return { ok: false, reason: "原消息已撤回，无法继续执行该操作" };
  }
  if (action.type === "edit") {
    if (original.body.startsWith(ATTACHMENT_MESSAGE_PREFIX)) {
      return { ok: false, reason: "附件消息不支持远程编辑正文" };
    }
    if (!isOriginalEligibleForRemoteEdit(original, undecryptedIds)) {
      return { ok: false, reason: "未送达或仅本机生成的消息不支持远程编辑，请使用「修改并重发 / 重新生成」" };
    }
  }
  return { ok: true, original };
}

/** 核验一条失败/部分送达控制动作行是否仍是目标原文的有效待重试动作（复核原文存在、已解密、未撤回、通道与端点兼容、未被更新已确认动作取代）。 */
export function validateControlActionForRetry(
  rows: Message[],
  controlRow: Message,
  me: string,
  undecryptedIds?: ReadonlySet<number>,
  hasMultipleRoomEndpoints = false,
): { ok: true; original: Message; action: Exclude<MessageAction, { type: "reply" }> } | { ok: false; reason: string } {
  if (isUndecryptedMessage(controlRow, undecryptedIds)) {
    return { ok: false, reason: "该操作记录尚未成功解密，禁止重试" };
  }
  if (controlRow.status !== "failed" && controlRow.status !== "partial") {
    return { ok: false, reason: "该操作当前状态无需或不允许重试" };
  }
  const action = parseMessageAction(controlRow.body);
  if (!action || action.type === "reply") {
    return { ok: false, reason: "原操作格式无效或已失效" };
  }
  const actor = resolveRowSender(controlRow, me);
  if (!controlRow.signatureOk || !FPR.test(actor)) {
    return { ok: false, reason: "原操作签名状态无效，禁止重试" };
  }
  const targetCheck = validateRemoteControlTarget(
    rows,
    action,
    actor,
    { contactId: controlRow.contactId, groupId: controlRow.groupId },
    undecryptedIds,
    hasMultipleRoomEndpoints,
  );
  if (!targetCheck.ok) {
    return targetCheck;
  }
  const original = targetCheck.original;
  if (!endpointsCompatibleForControl(original, controlRow, hasMultipleRoomEndpoints)) {
    return { ok: false, reason: "该操作的通道或端点归属与原消息冲突，已禁止跨线路重试" };
  }
  // 检查是否已被更新（或同序）的已确认动作取代
  for (const other of rows) {
    if (other.id === controlRow.id || other.id === original.id) continue;
    if (isUndecryptedMessage(other, undecryptedIds) || !isConfirmedControlRow(other)) continue;
    if (other.groupId !== original.groupId || other.contactId !== original.contactId) continue;
    if (!endpointsCompatibleForControl(original, other, hasMultipleRoomEndpoints)) continue;
    const otherAct = parseMessageAction(other.body);
    if (!otherAct || otherAct.type === "reply") continue;
    if (
      otherAct.targetMsgId !== action.targetMsgId ||
      otherAct.targetSender.toLowerCase() !== action.targetSender.toLowerCase()
    ) {
      continue;
    }
    const otherActor = other.senderFpr?.toLowerCase() ?? "";
    if (!FPR.test(otherActor)) continue;
    if (otherAct.type === "recall" && otherActor === action.targetSender.toLowerCase()) {
      return { ok: false, reason: "原消息已被撤回，旧失败操作已失效" };
    }
    if (
      action.type === "edit" &&
      otherAct.type === "edit" &&
      otherActor === actor &&
      compareControlOrder(other, controlRow) >= 0
    ) {
      return { ok: false, reason: "该消息已有更新的已确认编辑，旧失败编辑已失效" };
    }
    if (
      action.type === "reaction" &&
      otherAct.type === "reaction" &&
      otherActor === actor &&
      otherAct.emoji === action.emoji &&
      compareControlOrder(other, controlRow) >= 0
    ) {
      return { ok: false, reason: "该回应已有更新的已确认状态，旧失败操作已失效" };
    }
  }
  return { ok: true, original, action };
}

export interface PartitionedHiddenKeys {
  byConv: Map<string, Set<string>>;
  wildcard: Set<string>;
}

function sameStringSet(a: ReadonlySet<string> | undefined, b: ReadonlySet<string>): boolean {
  if (!a || a.size !== b.size) return false;
  for (const item of b) {
    if (!a.has(item)) return false;
  }
  return true;
}

/** 按会话维度拆分隐藏集合并保留结构共享（未受影响会话的隐藏桶复用原 Set 引用），防止无关会话投影缓存失效。 */
export function partitionHiddenKeysByConv(
  hidden: ReadonlySet<string>,
  prev?: PartitionedHiddenKeys | null,
): PartitionedHiddenKeys {
  const rawByConv = new Map<string, Set<string>>();
  const rawWildcard = new Set<string>();
  for (const key of hidden) {
    const normalized = normalizeLocalMessageKey(key);
    if (normalized) {
      const parsed = JSON.parse(normalized) as [number, string, string | null, string | null, number | null];
      const convKey = parsed[3] != null ? String(parsed[3]) : String(parsed[4]);
      let bucket = rawByConv.get(convKey);
      if (!bucket) {
        bucket = new Set();
        rawByConv.set(convKey, bucket);
      }
      bucket.add(normalized);
      continue;
    }
    rawWildcard.add(key);
  }
  const byConv = new Map<string, Set<string>>();
  for (const [convKey, bucket] of rawByConv) {
    const prevBucket = prev?.byConv.get(convKey);
    byConv.set(convKey, prevBucket && sameStringSet(prevBucket, bucket) ? prevBucket : bucket);
  }
  const wildcard = prev?.wildcard && sameStringSet(prev.wildcard, rawWildcard) ? prev.wildcard : rawWildcard;
  return { byConv, wildcard };
}

// 每次只处理一个会话。先建立发件人 + 消息 ID 索引，再回放动作，支持乱序到达与历史补齐。
// 既不接受负载自报的操作者，也不以昵称、方向或单独一个 msgId 作为授权依据。
export function projectConversation(
  rows: Message[],
  me: string,
  hidden: ReadonlySet<string>,
  undecryptedIds?: ReadonlySet<number>,
  hasMultipleRoomEndpoints = false,
): Message[] {
  if (
    !hidden.size &&
    !rows.some((m) => isActionEnvelope(m.body) || isUndecryptedMessage(m, undecryptedIds))
  ) {
    return rows;
  }
  const normMe = me.toLowerCase();
  const result: Message[] = [];
  const index = new Map<string, Message>();
  const controls: { row: Message; action: MessageAction; actor: string }[] = [];
  const replies = new Map<Message, string>();
  const reactions = new Map<Message, Map<Reaction, Set<string>>>();
  const keyFor = (sender: string | null, msgId: string) => (sender ?? "").toLowerCase() + "/" + msgId;
  for (const row of rows) {
    if (hidden.size && hidden.has(localMessageKey(row))) continue;
    let visible = { ...row, actions: row.actions ? { ...row.actions } : undefined };
    if (isUndecryptedMessage(row, undecryptedIds)) {
      visible = { ...visible, actions: { ...(visible.actions ?? {}), undecrypted: true } };
      result.push(visible);
      continue;
    }
    if (isActionEnvelope(row.body)) {
      const action = parseMessageAction(row.body);
      const actor = row.senderFpr?.toLowerCase() ?? "";
      if (!action || !row.signatureOk || !FPR.test(actor)) continue;
      if (action.type !== "reply") {
        controls.push({ row, action, actor });
        continue;
      }
      visible = { ...visible, body: action.text };
      replies.set(visible, keyFor(action.targetSender, action.targetMsgId));
    }
    const sender = row.senderFpr?.toLowerCase() ?? (row.direction === "out" ? normMe : "");
    if (FPR.test(sender)) index.set(keyFor(sender, row.msgId), visible);
    result.push(visible);
  }
  // 对相同时间戳使用双方一致的信封 ID 顺序，避免不同设备的本地行号造成分歧。
  controls.sort((a, b) => compareControlOrder(a.row, b.row));
  for (const { row, action, actor } of controls) {
    if (action.type === "reply") continue;
    const original = index.get(keyFor(action.targetSender, action.targetMsgId));
    if (!original || original.groupId !== row.groupId || original.contactId !== row.contactId) continue;
    if (original.actions?.undecrypted) continue;
    if (!endpointsCompatibleForControl(original, row, hasMultipleRoomEndpoints)) continue;
    if ((action.type === "edit" || action.type === "recall") && actor !== action.targetSender.toLowerCase()) continue;
    if (original.actions?.recalled || (action.type === "edit" && original.body.startsWith(ATTACHMENT_MESSAGE_PREFIX))) continue;
    // I-1: 禁止远程 edit 叠层覆盖尚未交付的出站原消息（sending/failed/local），避免气泡显示新版却重发/导出旧版
    if (
      action.type === "edit" &&
      original.direction === "out" &&
      (original.status === "sending" || original.status === "failed" || original.status === "local")
    ) {
      continue;
    }
    const display = original.actions ??= {};
    // I-4 & R4-6: 出站控制动作处于 local / sending / failed / partial 时尚未确认完全交付，
    // 不无条件当作已完成事实覆盖原文或清空 pendingActions，保留持续可恢复状态；
    // 入站控制动作（direction === "in"，含正常入站 status === "local"）已实际送达本机，正常应用。
    if (
      row.direction === "out" &&
      (row.status === "failed" || row.status === "sending" || row.status === "local" || row.status === "partial")
    ) {
      (display.pendingActions ??= []).push({
        id: row.id,
        blocks: row.blocks,
        status: row.status,
        actionType: action.type,
        ...(action.type === "edit" ? { text: action.text } : {}),
        ...(action.type === "reaction" ? { emoji: action.emoji } : {}),
      });
      continue;
    }
    if (action.type === "recall") {
      original.body = "已撤回";
      original.blocks = [];
      original.actions = { recalled: true };
      reactions.delete(original);
      replies.delete(original);
    } else if (action.type === "edit") {
      original.body = action.text;
      // I-1: 已编辑气泡清除旧原信密文块，杜绝复制/导出旧版原文 A
      original.blocks = [];
      display.edited = true;
      if (display.pendingActions?.length) {
        display.pendingActions = display.pendingActions.filter((x) => x.actionType !== "edit");
        if (!display.pendingActions.length) delete display.pendingActions;
      }
    } else if (action.type === "reaction") {
      const map = reactions.get(original) ?? new Map<Reaction, Set<string>>();
      const users = map.get(action.emoji) ?? new Set<string>();
      if (action.active) users.add(actor);
      else users.delete(actor);
      map.set(action.emoji, users);
      reactions.set(original, map);
      // 附加打磨 #2: 同一消息同一表情已有更新的已确认反应时，同步清理同表情的过期失败/部分送达 pendingAction
      if (actor === normMe && display.pendingActions?.length) {
        display.pendingActions = display.pendingActions.filter(
          (x) => !(x.actionType === "reaction" && x.emoji === action.emoji),
        );
        if (!display.pendingActions.length) delete display.pendingActions;
      }
    }
  }
  for (const [message, map] of reactions) {
    (message.actions ??= {}).reactions = REACTIONS.flatMap(emoji => {
      const users = map.get(emoji);
      return users?.size ? [{ emoji, count: users.size, mine: users.has(normMe) }] : [];
    });
  }
  for (const [message, target] of replies) {
    const origin = index.get(target);
    const sameConv = Boolean(
      origin &&
        origin.groupId === message.groupId &&
        origin.contactId === message.contactId &&
        endpointsCompatibleForControl(origin, message),
    );
    (message.actions ??= {}).reply = sameConv && origin
      ? { id: origin.id, preview: messagePreview(origin) }
      : { preview: "原消息不可用" };
  }
  return result;
}
