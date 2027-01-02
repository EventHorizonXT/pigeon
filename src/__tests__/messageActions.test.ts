import { describe, expect, it } from "vitest";
import {
  channelsCompatibleForControl,
  encodeMessageAction,
  endpointsCompatibleForControl,
  extractEditableText,
  hasConfirmedSupersedingControl,
  isOriginalEligibleForReplaceEdit,
  isUnconfirmedOutboundControl,
  isUndecryptedMessage,
  localMessageKey,
  normalizeLocalMessageKey,
  parseMessageAction,
  partitionHiddenKeysByConv,
  projectConversation,
  validateControlActionForRetry,
} from "../lib/messageActions";
import { LOCAL_ENC_PREFIX } from "../lib/localCrypto";
import {
  changePreference,
  emptyPreferences,
  parseHiddenMessages,
  parsePreferences,
  parseSortPreferences,
  planLegacyHiddenMigration,
  serializeHiddenMessages,
  serializePreferences,
  serializeSortPreferences,
  sortConversations,
} from "../lib/conversationPreferences";
import type { Message } from "../lib/types";

const ALICE = "a".repeat(40);
const BOB = "b".repeat(40);
const CAROL = "c".repeat(40);

function msg(id: number, body: string, opts: Partial<Message> = {}): Message {
  return {
    id,
    contactId: 1,
    groupId: null,
    direction: "in",
    body,
    msgId: "m" + id,
    blocks: [],
    signatureOk: true,
    status: "sent",
    senderFpr: BOB,
    createdAt: id,
    ...opts,
  };
}

describe("messageActions", () => {
  it("round-trips strict actions and rejects malformed or unsafe payloads", () => {
    const encoded = encodeMessageAction({ type: "edit", targetMsgId: "m1", targetSender: ALICE, text: "更新后的正文" });
    expect(parseMessageAction(encoded)).toEqual({ type: "edit", targetMsgId: "m1", targetSender: ALICE, text: "更新后的正文" });
    expect(parseMessageAction(encoded + " ")).toBeNull();
    expect(parseMessageAction("PIGEON_ACTION_V1:" + JSON.stringify({ type: "edit", targetMsgId: "m1", targetSender: ALICE, text: "x", extra: 1 }))).toBeNull();
    expect(() => encodeMessageAction({ type: "edit", targetMsgId: "m1", targetSender: ALICE, text: "PIGEON_ACTION_V1:x" })).toThrow();
  });

  it("projects reply, edit, recall and reaction without exposing protocol text", () => {
    const original = msg(1, "原文", { direction: "in", senderFpr: BOB, blocks: ["OLD_BLOCK_A"] });
    const reply = msg(2, encodeMessageAction({ type: "reply", targetMsgId: original.msgId, targetSender: BOB, text: "回复" }),
      { direction: "out", senderFpr: ALICE });
    const edit = msg(3, encodeMessageAction({ type: "edit", targetMsgId: original.msgId, targetSender: BOB, text: "修改" }),
      { direction: "in", senderFpr: BOB });
    const reaction = msg(4, encodeMessageAction({ type: "reaction", targetMsgId: original.msgId, targetSender: BOB, emoji: "👍", active: true }),
      { direction: "out", senderFpr: ALICE });
    const projected = projectConversation([original, reply, edit, reaction], ALICE, new Set());
    expect(projected.map(row => row.body)).toEqual(["修改", "回复"]);
    expect(projected[0].actions?.edited).toBe(true);
    expect(projected[0].blocks).toEqual([]);
    expect(projected[0].actions?.reactions).toEqual([{ emoji: "👍", count: 1, mine: true }]);
    expect(projected[1].actions?.reply).toEqual({ id: 1, preview: "修改" });

    // 真实成功的 recall 动作：清空原文、密文块与反应，且引用预览变为“已撤回”
    const recall = msg(5, encodeMessageAction({ type: "recall", targetMsgId: original.msgId, targetSender: BOB }),
      { direction: "in", senderFpr: BOB, status: "local" });
    const afterRecall = projectConversation([original, reply, edit, reaction, recall], ALICE, new Set());
    expect(afterRecall.map(row => row.body)).toEqual(["已撤回", "回复"]);
    expect(afterRecall[0].actions?.recalled).toBe(true);
    expect(afterRecall[0].blocks).toEqual([]);
    expect(afterRecall[0].actions?.reactions).toBeUndefined();
    expect(afterRecall[1].actions?.reply).toEqual({ id: 1, preview: "已撤回" });
  });

  it("Minor #6: direct recall without prior edit clears original blocks, reactions, and reply preview", () => {
    const originalWithBlocks = msg(101, "未编辑直撤原文", {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      blocks: ["BLK_ORIG_1", "BLK_ORIG_2"],
      channel: "relay",
    });
    const reply = msg(102, encodeMessageAction({ type: "reply", targetMsgId: originalWithBlocks.msgId, targetSender: ALICE, text: "引用回复" }),
      { direction: "in", senderFpr: BOB, channel: "relay" });
    const reaction = msg(103, encodeMessageAction({ type: "reaction", targetMsgId: originalWithBlocks.msgId, targetSender: ALICE, emoji: "❤️", active: true }),
      { direction: "in", senderFpr: BOB, channel: "relay" });
    const directRecall = msg(104, encodeMessageAction({ type: "recall", targetMsgId: originalWithBlocks.msgId, targetSender: ALICE }),
      { direction: "out", senderFpr: ALICE, status: "sent", channel: "relay" });

    const projected = projectConversation([originalWithBlocks, reply, reaction, directRecall], ALICE, new Set());
    expect(projected).toHaveLength(2);
    expect(projected[0].body).toBe("已撤回");
    expect(projected[0].blocks).toEqual([]);
    expect(projected[0].actions).toEqual({ recalled: true });
    expect(projected[0].actions?.reactions).toBeUndefined();
    expect(projected[1].actions?.reply).toEqual({ id: 101, preview: "已撤回" });
  });

  it("rejects cross-identity, cross-channel and unsigned edit, recall and reaction frames", () => {
    const original = msg(1, "原文", { direction: "in", senderFpr: BOB, channel: "room" });
    const forgedEdit = msg(2, encodeMessageAction({ type: "edit", targetMsgId: original.msgId, targetSender: BOB, text: "伪造" }),
      { direction: "in", senderFpr: CAROL, channel: "room" });
    const forgedRecall = msg(3, encodeMessageAction({ type: "recall", targetMsgId: original.msgId, targetSender: BOB }),
      { direction: "in", senderFpr: CAROL, channel: "room" });
    const unsignedEdit = msg(4, encodeMessageAction({ type: "edit", targetMsgId: original.msgId, targetSender: BOB, text: "未验签修改" }),
      { direction: "in", senderFpr: BOB, signatureOk: false, channel: "room" });
    const unsignedReaction = msg(5, encodeMessageAction({ type: "reaction", targetMsgId: original.msgId, targetSender: BOB, emoji: "😂", active: true }),
      { direction: "in", senderFpr: CAROL, signatureOk: false, channel: "room" });
    // I-3: 独立房间原消息拒绝私人中继发来的控制帧
    const crossChannelEdit = msg(6, encodeMessageAction({ type: "edit", targetMsgId: original.msgId, targetSender: BOB, text: "跨线路修改" }),
      { direction: "in", senderFpr: BOB, channel: "relay" });
    const crossChannelRecall = msg(7, encodeMessageAction({ type: "recall", targetMsgId: original.msgId, targetSender: BOB }),
      { direction: "in", senderFpr: BOB, channel: "relay" });
    const reaction = msg(8, encodeMessageAction({ type: "reaction", targetMsgId: original.msgId, targetSender: BOB, emoji: "🙏", active: true }),
      { direction: "in", senderFpr: CAROL, channel: "room" });
    const projected = projectConversation(
      [original, forgedEdit, forgedRecall, unsignedEdit, unsignedReaction, crossChannelEdit, crossChannelRecall, reaction],
      ALICE,
      new Set(),
    );
    expect(projected.map(row => row.body)).toEqual(["原文"]);
    expect(projected[0].actions?.reactions).toEqual([{ emoji: "🙏", count: 1, mine: false }]);
  });

  it("enforces I-1 undelivered edit guard, R3-2/R3-3 undecrypted & control eligibility, and M-7 hidden bucket sharing", () => {
    // I-1: failed/local/sending 原消息不接受远程 edit 叠层
    const failedOrig = msg(10, "旧敏感A", { direction: "out", senderFpr: ALICE, status: "failed", blocks: ["BLK_A"] });
    const editOnFailed = msg(11, encodeMessageAction({ type: "edit", targetMsgId: failedOrig.msgId, targetSender: ALICE, text: "新B" }),
      { direction: "out", senderFpr: ALICE, status: "sent" });
    const p1 = projectConversation([failedOrig, editOnFailed], ALICE, new Set());
    expect(p1[0].body).toBe("旧敏感A");
    expect(p1[0].actions?.edited).toBeUndefined();

    // I-4: 未确认交付的出站 local/sending 撤回不会伪装为已撤回，也不误判原文已被取代（同通道匹配）
    const sentOrig = msg(20, "已发原文", { direction: "out", senderFpr: ALICE, status: "sent", channel: "relay" });
    const localPendingRecall = msg(21, encodeMessageAction({ type: "recall", targetMsgId: sentOrig.msgId, targetSender: ALICE }),
      { direction: "out", senderFpr: ALICE, status: "local", blocks: ["BLK_RECALL"], channel: "relay" });
    const crossOfflineRecall = msg(210, encodeMessageAction({ type: "recall", targetMsgId: sentOrig.msgId, targetSender: ALICE }),
      { direction: "out", senderFpr: ALICE, status: "sent", blocks: [], channel: "offline" });
    const sendingPendingEdit = msg(22, encodeMessageAction({ type: "edit", targetMsgId: sentOrig.msgId, targetSender: ALICE, text: "发送中" }),
      { direction: "out", senderFpr: ALICE, status: "sending", blocks: ["BLK_EDIT"], channel: "relay" });
    const inboundLocal = msg(23, "正常入站消息", { direction: "in", senderFpr: BOB, status: "local", channel: "relay" });
    const p2 = projectConversation([sentOrig, localPendingRecall, crossOfflineRecall, sendingPendingEdit, inboundLocal], ALICE, new Set());
    expect(p2.map(r => r.body)).toEqual(["已发原文", "正常入站消息"]);
    expect(p2[0].actions?.recalled).toBeUndefined();
    expect(p2[0].actions?.pendingActions?.map(a => [a.status, a.actionType])).toEqual([
      ["local", "recall"],
      ["sending", "edit"],
    ]);
    expect(hasConfirmedSupersedingControl([sentOrig, localPendingRecall, crossOfflineRecall, sendingPendingEdit], sentOrig, ALICE).superseded).toBe(false);

    // R6-1: 非 room 通道严格按值全等（严禁 offline / null / relay 互认）
    expect(channelsCompatibleForControl("relay", "offline")).toBe(false);
    expect(channelsCompatibleForControl("offline", "relay")).toBe(false);
    expect(channelsCompatibleForControl(null, "relay")).toBe(false);
    expect(channelsCompatibleForControl("relay", null)).toBe(false);
    expect(channelsCompatibleForControl(null, "offline")).toBe(false);
    expect(channelsCompatibleForControl("offline", null)).toBe(false);
    expect(channelsCompatibleForControl("relay", "relay")).toBe(true);
    expect(channelsCompatibleForControl("offline", "offline")).toBe(true);
    expect(channelsCompatibleForControl(null, null, { requireExplicitChannel: true })).toBe(false);
    expect(
      endpointsCompatibleForControl(
        { channel: "room", endpointId: null },
        { channel: "room", endpointId: null },
        false,
        { requireExplicitChannel: true },
      ),
    ).toBe(false);

    // R3-2: 已有更新的已确认 edit 时，旧失败 edit 不可重试
    const staleFailedEdit = msg(24, encodeMessageAction({ type: "edit", targetMsgId: sentOrig.msgId, targetSender: ALICE, text: "旧编辑" }),
      { direction: "out", senderFpr: ALICE, status: "failed", channel: "relay", createdAt: 24 });
    const newerConfirmedEdit = msg(25, encodeMessageAction({ type: "edit", targetMsgId: sentOrig.msgId, targetSender: ALICE, text: "新编辑" }),
      { direction: "out", senderFpr: ALICE, status: "sent", channel: "relay", createdAt: 25 });
    expect(validateControlActionForRetry([sentOrig, staleFailedEdit, newerConfirmedEdit], staleFailedEdit, ALICE).ok).toBe(false);

    // R3-3: 未解密行标记 undecrypted 且不可替换编辑；失败 reply 提取出正文与引用目标
    const undecryptedRow = msg(30, `${LOCAL_ENC_PREFIX}ciphertext`, { direction: "out", senderFpr: ALICE, status: "failed" });
    expect(isUndecryptedMessage(undecryptedRow)).toBe(true);
    expect(isOriginalEligibleForReplaceEdit(undecryptedRow)).toBe(false);
    expect(extractEditableText(undecryptedRow.body)).toBeNull();
    const p3 = projectConversation([undecryptedRow], ALICE, new Set());
    expect(p3[0].actions?.undecrypted).toBe(true);

    const failedReplyBody = encodeMessageAction({ type: "reply", targetMsgId: sentOrig.msgId, targetSender: ALICE, text: "草稿回复" });
    expect(extractEditableText(failedReplyBody)).toEqual({
      text: "草稿回复",
      replyTarget: { targetMsgId: sentOrig.msgId, targetSender: ALICE },
    });

    // M-7: partitionHiddenKeysByConv 结构共享——修改会话 1 隐藏集时不改变会话 2 已有桶的 Set 引用
    const carolKey = localMessageKey(msg(40, "c", { contactId: 2 }));
    const bobKey = localMessageKey(msg(41, "b", { contactId: 1 }));
    const firstPart = partitionHiddenKeysByConv(new Set([carolKey]));
    const secondPart = partitionHiddenKeysByConv(new Set([carolKey, bobKey]), firstPart);
    expect(secondPart.byConv.get("2")).toBe(firstPart.byConv.get("2"));
    expect(secondPart.wildcard).toBe(firstPart.wildcard);
  });

  it("R4-3 & R4-6 & Polish #2: endpoint isolation, partial recall recovery, and confirmed reaction prunes stale failed entry", () => {
    // R4-3: 同联系人 E1/E2 双独立房间下，E2 控制行不得改写或取代 E1 原文投影
    const e1Orig = msg(50, "E1 原文", {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: "ep-1",
    });
    const e2Edit = msg(51, encodeMessageAction({ type: "edit", targetMsgId: e1Orig.msgId, targetSender: ALICE, text: "E2篡改" }), {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: "ep-2",
    });
    const e2Recall = msg(52, encodeMessageAction({ type: "recall", targetMsgId: e1Orig.msgId, targetSender: ALICE }), {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: "ep-2",
    });
    const missingEpEdit = msg(53, encodeMessageAction({ type: "edit", targetMsgId: e1Orig.msgId, targetSender: ALICE, text: "缺端点篡改" }), {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: null,
    });
    expect(endpointsCompatibleForControl(e1Orig, e2Edit, true)).toBe(false);
    expect(endpointsCompatibleForControl(e1Orig, missingEpEdit, true)).toBe(false);
    // R5-1: 确定性规则，不再随当前房间数翻转——显式端点与缺端点一律不兼容！
    expect(endpointsCompatibleForControl(e1Orig, missingEpEdit, false)).toBe(false);
    const legacyNullOrig = msg(54, "遗留无端点原文", {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: null,
    });
    expect(endpointsCompatibleForControl(legacyNullOrig, e2Edit, false)).toBe(false);
    expect(endpointsCompatibleForControl(legacyNullOrig, missingEpEdit, false)).toBe(true);
    // R5-1: 跨端点 reply 预览也不得关联不同端点的原文
    const e2CrossReply = msg(55, encodeMessageAction({ type: "reply", targetMsgId: e1Orig.msgId, targetSender: ALICE, text: "跨端回复" }), {
      direction: "in",
      senderFpr: BOB,
      status: "local",
      channel: "room",
      endpointId: "ep-2",
    });
    const pMulti = projectConversation([e1Orig, e2Edit, e2Recall, missingEpEdit, e2CrossReply], ALICE, new Set(), undefined, true);
    expect(pMulti[0].body).toBe("E1 原文");
    expect(pMulti[0].actions?.edited).toBeUndefined();
    expect(pMulti[0].actions?.recalled).toBeUndefined();
    expect(pMulti[1].actions?.reply?.preview).toBe("原消息不可用");
    expect(hasConfirmedSupersedingControl([e1Orig, e2Edit, e2Recall], e1Orig, ALICE, undefined, true).superseded).toBe(false);

    // R4-6: 群房间撤回产生 partial 时不得清空原文/密文块/pendingActions，且允许 retryAction 与被历史同步过滤
    const grpOrig = msg(60, "群原文", {
      contactId: null,
      groupId: "sr_grp1",
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      blocks: ["BLK_GRP"],
      channel: "room",
      endpointId: "ep-grp-1",
    });
    const partialRecall = msg(61, encodeMessageAction({ type: "recall", targetMsgId: grpOrig.msgId, targetSender: ALICE }), {
      contactId: null,
      groupId: "sr_grp1",
      direction: "out",
      senderFpr: ALICE,
      status: "partial",
      blocks: ["BLK_PARTIAL_RECALL"],
      channel: "room",
      endpointId: "ep-grp-1",
    });
    expect(isUnconfirmedOutboundControl(partialRecall)).toBe(true);
    const pPartial = projectConversation([grpOrig, partialRecall], ALICE, new Set());
    expect(pPartial[0].body).toBe("群原文");
    expect(pPartial[0].blocks).toEqual(["BLK_GRP"]);
    expect(pPartial[0].actions?.recalled).toBeUndefined();
    expect(pPartial[0].actions?.pendingActions).toEqual([
      { id: 61, blocks: ["BLK_PARTIAL_RECALL"], status: "partial", actionType: "recall" },
    ]);
    expect(validateControlActionForRetry([grpOrig, partialRecall], partialRecall, ALICE).ok).toBe(true);

    // 附加打磨 #2: 同消息同表情有更新的已确认反应时，自动清理旧失败反应 pendingAction，但保留其他表情的失败项
    const failedThumb = msg(70, encodeMessageAction({ type: "reaction", targetMsgId: e1Orig.msgId, targetSender: ALICE, emoji: "👍", active: true }), {
      direction: "out",
      senderFpr: ALICE,
      status: "failed",
      channel: "room",
      endpointId: "ep-1",
      createdAt: 70,
    });
    const failedHeart = msg(71, encodeMessageAction({ type: "reaction", targetMsgId: e1Orig.msgId, targetSender: ALICE, emoji: "❤️", active: true }), {
      direction: "out",
      senderFpr: ALICE,
      status: "failed",
      channel: "room",
      endpointId: "ep-1",
      createdAt: 71,
    });
    const confirmedThumb = msg(72, encodeMessageAction({ type: "reaction", targetMsgId: e1Orig.msgId, targetSender: ALICE, emoji: "👍", active: true }), {
      direction: "out",
      senderFpr: ALICE,
      status: "sent",
      channel: "room",
      endpointId: "ep-1",
      createdAt: 72,
    });
    const pReact = projectConversation([e1Orig, failedThumb, failedHeart, confirmedThumb], ALICE, new Set());
    expect(pReact[0].actions?.reactions).toEqual([{ emoji: "👍", count: 1, mine: true }]);
    expect(pReact[0].actions?.pendingActions?.map((a) => [a.id, a.emoji])).toEqual([[71, "❤️"]]);
  });
});

describe("conversation preferences", () => {
  it("isolates, splits, sorts pinned before normal and archived last, and throws on corrupted members (R3-5)", () => {
    let prefs = emptyPreferences();
    prefs = changePreference(prefs, "pinned", "chat:2", true);
    prefs = changePreference(prefs, "archived", "chat:3", true);
    prefs = changePreference(prefs, "hidden", '[1,"m1","aaa",null,1]', true);
    expect(sortConversations([
      { convKey: "chat:1", createdAt: 20 },
      { convKey: "chat:2", createdAt: 10 },
      { convKey: "chat:3", createdAt: 99 },
    ], prefs).map(x => x.convKey)).toEqual(["chat:2", "chat:1", "chat:3"]);
    expect(parsePreferences(JSON.stringify({ pinned: ["chat:2"], archived: [], hidden: [] })).pinned.has("chat:2")).toBe(true);

    // R3-5: 非法键、非字符串成员、空字符串、非对象均严格抛错，绝不静默过滤
    expect(() => parsePreferences(JSON.stringify({ pinned: ["javascript:"], archived: [], hidden: [] }))).toThrow();
    expect(() => parsePreferences(JSON.stringify({ pinned: [123], archived: [], hidden: [] }))).toThrow();
    expect(() => parsePreferences("")).toThrow();
    expect(() => parseSortPreferences(JSON.stringify({ pinned: ["chat:2"], archived: [null] }))).toThrow();
    expect(() => parseSortPreferences(JSON.stringify({ pinned: ["chat:2"], archived: [], hidden: [42] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: [123] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: [""] }))).toThrow();
    expect(() => parseHiddenMessages("")).toThrow();

    // I-5 & R4-7: 分离序列化与解析 + 严格五元组语法校验与空白规范化 + 拒绝 "h1"/"not-a-message-key"
    const sortParsed = parseSortPreferences(serializeSortPreferences(prefs));
    expect(sortParsed.pinned.has("chat:2")).toBe(true);
    expect(sortParsed.archived.has("chat:3")).toBe(true);
    expect(sortParsed.legacyHidden).toBeUndefined();
    const canonicalTuple = localMessageKey(msg(1, "m1", { senderFpr: ALICE, groupId: null, contactId: 1 }));
    const spacedTuple = `[ 1 , "m1" , "${ALICE}" , null , 1 ]`;
    expect(normalizeLocalMessageKey(spacedTuple)).toBe(canonicalTuple);
    const legacyParsed = parseSortPreferences(JSON.stringify({ pinned: ["chat:2"], archived: [], hidden: [spacedTuple] }));
    expect(legacyParsed.legacyHidden?.has(canonicalTuple)).toBe(true);
    const hiddenFromSpaced = parseHiddenMessages(JSON.stringify({ hidden: [spacedTuple] }));
    expect(hiddenFromSpaced.has(canonicalTuple)).toBe(true);
    // 规范化后可精确遮蔽对应消息
    const targetMsg = msg(1, "应被隐藏正文", { senderFpr: ALICE, groupId: null, contactId: 1 });
    expect(projectConversation([targetMsg], ALICE, hiddenFromSpaced)).toEqual([]);
    // 任意无法识别的字符串（"h1"、"not-a-message-key"、非法长度/类型）一律抛错触发 fail-closed
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ["not-a-message-key"] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ["h1"] }))).toThrow();
    expect(() => parseSortPreferences(JSON.stringify({ pinned: ["chat:2"], archived: [], hidden: ["h1"] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ['[1,"m1","aaa"]'] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ['["bad-id","m1","aaa",null,1]'] }))).toThrow();
    // Section 3: 拒绝无归属（双 null）、空 id+空 msgId、空发件人串、contactId<=0 等垃圾五元组
    expect(normalizeLocalMessageKey('[0,"","aaa",null,1]')).toBeNull();
    expect(normalizeLocalMessageKey('[1,"m1","",null,1]')).toBeNull();
    expect(normalizeLocalMessageKey('[1,"m1","aaa",null,null]')).toBeNull();
    expect(normalizeLocalMessageKey('[1,"m1","aaa","g1",1]')).toBeNull();
    expect(normalizeLocalMessageKey('[1,"m1","aaa",null,0]')).toBeNull();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ['[1,"m1","aaa",null,null]'] }))).toThrow();
    expect(() => parseHiddenMessages(JSON.stringify({ hidden: ['[0,"","aaa",null,1]'] }))).toThrow();
    expect(parseHiddenMessages(serializeHiddenMessages(prefs.hidden)).has('[1,"m1","aaa",null,1]')).toBe(true);
    expect(() => parseHiddenMessages(JSON.stringify({ broken: true }))).toThrow();

    // R6-8: 全部写入口（serializeHiddenMessages / serializeSortPreferences / serializePreferences / changePreference / planLegacyHiddenMigration）
    // 统一强制调用 normalizeLocalMessageKey，拒绝空、全零、空 sender、非正 contact、双空、双非空与非法 JSON 五元组！
    const badHiddenKeys = [
      "",
      "h1",
      '[0,"","aaa",null,1]',
      '[1,"m1","",null,1]',
      '[1,"m1","aaa",null,null]',
      '[1,"m1","aaa","g1",1]',
      '[1,"m1","aaa",null,0]',
      '[1,"m1","aaa",null,-3]',
      "not-json",
    ];
    for (const bad of badHiddenKeys) {
      expect(() => serializeHiddenMessages(new Set([bad]))).toThrow();
      expect(() => serializeSortPreferences({ pinned: new Set(), archived: new Set() }, new Set([bad]))).toThrow();
      expect(() => serializePreferences({ pinned: new Set(), archived: new Set(), hidden: new Set([bad]) })).toThrow();
      expect(() => changePreference(emptyPreferences(), "hidden", bad, true)).toThrow();
    }
    // 规范化空白五元组在写入口自动归一化为标准紧凑格式
    const serializedSpaced = serializeHiddenMessages(new Set([spacedTuple]));
    expect(JSON.parse(serializedSpaced)).toEqual({ hidden: [canonicalTuple] });
    const changedSpaced = changePreference(emptyPreferences(), "hidden", spacedTuple, true);
    expect(changedSpaced.hidden.has(canonicalTuple)).toBe(true);
    // 结构化迁移决策：合法旧备份 -> migrated / backup_preserved；非法旧备份 -> corrupted
    expect(
      planLegacyHiddenMigration({
        hasSeparateHiddenEntry: false,
        separateHiddenOk: true,
        sortEntryCorrupted: false,
        hasSortEntry: true,
        legacyHidden: new Set([spacedTuple]),
      }).status,
    ).toBe("migrated");
    expect(
      planLegacyHiddenMigration({
        hasSeparateHiddenEntry: true,
        separateHiddenOk: false,
        sortEntryCorrupted: false,
        hasSortEntry: true,
        legacyHidden: new Set([spacedTuple]),
      }).status,
    ).toBe("backup_preserved");
    expect(
      planLegacyHiddenMigration({
        hasSeparateHiddenEntry: true,
        separateHiddenOk: false,
        sortEntryCorrupted: false,
        hasSortEntry: true,
        legacyHidden: new Set(['[0,"","aaa",null,1]']),
      }).status,
    ).toBe("corrupted");
  });
});
