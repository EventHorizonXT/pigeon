import { isValidConvKey } from "./messageOrdering";
import { normalizeLocalMessageKey } from "./messageActions";

export type ConversationPreferences = {
  pinned: ReadonlySet<string>;
  archived: ReadonlySet<string>;
  hidden: ReadonlySet<string>;
};

export function emptyPreferences(): ConversationPreferences {
  return { pinned: new Set(), archived: new Set(), hidden: new Set() };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeStrictConvKey(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label}包含非字符串成员`);
  }
  const isRoomKey = value.startsWith("room:") && value.length > 5;
  if (!isValidConvKey(value) && !isRoomKey) {
    throw new Error(`${label}包含非法会话键`);
  }
  return value;
}

function normalizeStrictHiddenKey(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label}包含非字符串隐藏项`);
  }
  const normalized = normalizeLocalMessageKey(value);
  if (!normalized) {
    throw new Error(`${label}包含非法隐藏项`);
  }
  return normalized;
}

function readStrictConvKeys(rawList: unknown, label: string): Set<string> {
  if (!Array.isArray(rawList)) throw new Error(`${label}格式无效`);
  const out = new Set<string>();
  for (const value of rawList) {
    out.add(normalizeStrictConvKey(value, label));
  }
  return out;
}

function readStrictHiddenKeys(rawList: unknown, label: string): Set<string> {
  if (!Array.isArray(rawList)) throw new Error(`${label}格式无效`);
  const out = new Set<string>();
  for (const value of rawList) {
    out.add(normalizeStrictHiddenKey(value, label));
  }
  return out;
}

/** R6-8: 统一写前/迁移/重置入口的严格规范化集合校验（与读取共用同一 normalizeLocalMessageKey 规则）。 */
export function normalizeHiddenKeySet(keys: Iterable<string>, label = "本机隐藏消息"): Set<string> {
  const out = new Set<string>();
  for (const key of keys) {
    out.add(normalizeStrictHiddenKey(key, label));
  }
  return out;
}

export function normalizeConvKeySet(keys: Iterable<string>, label = "会话偏好"): Set<string> {
  const out = new Set<string>();
  for (const key of keys) {
    out.add(normalizeStrictConvKey(key, label));
  }
  return out;
}

export type LegacyHiddenMigrationPlan =
  | { status: "none"; hidden: Set<string>; needsMigration: false; backup: null }
  | { status: "migrated"; hidden: Set<string>; needsMigration: true; backup: Set<string> }
  | { status: "backup_preserved"; hidden: null; needsMigration: false; backup: Set<string> }
  | { status: "corrupted"; hidden: null; needsMigration: false; backup: null };

/** R6-8: 为旧版组合键中的 hidden 字段建立显式、结构化迁移与备份决策。 */
export function planLegacyHiddenMigration(params: {
  hasSeparateHiddenEntry: boolean;
  separateHiddenOk: boolean;
  sortEntryCorrupted: boolean;
  hasSortEntry: boolean;
  legacyHidden?: ReadonlySet<string> | null;
}): LegacyHiddenMigrationPlan {
  let validLegacy: Set<string> | null = null;
  if (params.legacyHidden && params.legacyHidden.size > 0) {
    try {
      validLegacy = normalizeHiddenKeySet(params.legacyHidden, "旧版隐藏消息");
    } catch {
      return { status: "corrupted", hidden: null, needsMigration: false, backup: null };
    }
  }
  if (params.hasSeparateHiddenEntry) {
    if (params.separateHiddenOk) {
      return { status: "none", hidden: new Set(), needsMigration: false, backup: null };
    }
    if (validLegacy && validLegacy.size > 0) {
      return { status: "backup_preserved", hidden: null, needsMigration: false, backup: validLegacy };
    }
    return { status: "corrupted", hidden: null, needsMigration: false, backup: null };
  }
  if (params.sortEntryCorrupted && params.hasSortEntry) {
    return { status: "corrupted", hidden: null, needsMigration: false, backup: null };
  }
  if (validLegacy && validLegacy.size > 0) {
    return { status: "migrated", hidden: new Set(validLegacy), needsMigration: true, backup: validLegacy };
  }
  return { status: "none", hidden: new Set(), needsMigration: false, backup: null };
}

export function parsePreferences(text: string): ConversationPreferences {
  if (typeof text !== "string" || !text.trim()) throw new Error("会话偏好格式无效");
  const raw = JSON.parse(text);
  if (!isPlainObject(raw)) throw new Error("会话偏好格式无效");
  return {
    pinned: readStrictConvKeys(raw.pinned, "会话置顶偏好"),
    archived: readStrictConvKeys(raw.archived, "会话归档偏好"),
    hidden: readStrictHiddenKeys(raw.hidden, "本机隐藏消息"),
  };
}

export function parseSortPreferences(text: string): {
  pinned: Set<string>;
  archived: Set<string>;
  legacyHidden?: Set<string>;
} {
  if (typeof text !== "string" || !text.trim()) throw new Error("会话排序偏好格式无效");
  const raw = JSON.parse(text);
  if (!isPlainObject(raw)) {
    throw new Error("会话排序偏好格式无效");
  }
  const pinned = readStrictConvKeys(raw.pinned, "会话置顶偏好");
  const archived = readStrictConvKeys(raw.archived, "会话归档偏好");
  let legacyHidden: Set<string> | undefined;
  if ("hidden" in raw && raw.hidden !== undefined) {
    legacyHidden = readStrictHiddenKeys(raw.hidden, "旧版隐藏消息");
  }
  return {
    pinned,
    archived,
    ...(legacyHidden ? { legacyHidden } : {}),
  };
}

export function parseHiddenMessages(text: string): Set<string> {
  if (typeof text !== "string" || !text.trim()) throw new Error("本机隐藏消息格式无效");
  const raw = JSON.parse(text);
  const list = Array.isArray(raw) ? raw : isPlainObject(raw) ? raw.hidden : null;
  return readStrictHiddenKeys(list, "本机隐藏消息");
}

export function serializePreferences(prefs: ConversationPreferences): string {
  const pinned = [...normalizeConvKeySet(prefs.pinned, "会话置顶偏好")];
  const archived = [...normalizeConvKeySet(prefs.archived, "会话归档偏好")];
  const hidden = [...normalizeHiddenKeySet(prefs.hidden, "本机隐藏消息")];
  return JSON.stringify({ pinned, archived, hidden });
}

export function serializeSortPreferences(
  prefs: Pick<ConversationPreferences, "pinned" | "archived">,
  legacyHiddenBackup?: ReadonlySet<string> | null,
): string {
  const pinned = [...normalizeConvKeySet(prefs.pinned, "会话置顶偏好")];
  const archived = [...normalizeConvKeySet(prefs.archived, "会话归档偏好")];
  if (legacyHiddenBackup && legacyHiddenBackup.size > 0) {
    const normalizedBackup = [...normalizeHiddenKeySet(legacyHiddenBackup, "旧版隐藏消息")];
    return JSON.stringify({
      pinned,
      archived,
      hidden: normalizedBackup,
    });
  }
  return JSON.stringify({ pinned, archived });
}

export function serializeHiddenMessages(hidden: ReadonlySet<string>): string {
  const normalized = [...normalizeHiddenKeySet(hidden, "本机隐藏消息")];
  return JSON.stringify({ hidden: normalized });
}

export function changePreference(state: ConversationPreferences, field: keyof ConversationPreferences, key: string, on: boolean) {
  const canonicalKey =
    field === "hidden"
      ? normalizeStrictHiddenKey(key, "本机隐藏消息")
      : normalizeStrictConvKey(key, field === "pinned" ? "会话置顶偏好" : "会话归档偏好");
  const set = new Set(state[field]);
  if (on) set.add(canonicalKey);
  else set.delete(canonicalKey);
  return { ...state, [field]: set };
}

export function sortConversations<T extends { convKey: string; createdAt: number }>(items: T[], prefs: ConversationPreferences) {
  return items.sort((a, b) =>
    Number(prefs.archived.has(a.convKey)) - Number(prefs.archived.has(b.convKey)) ||
    Number(prefs.pinned.has(b.convKey)) - Number(prefs.pinned.has(a.convKey)) ||
    b.createdAt - a.createdAt);
}
