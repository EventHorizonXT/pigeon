// 消息分页读取回归测试：覆盖 Web IndexedDB 游标/高水位/未归属/缺索引/会话与代次守卫/跨身份隔离及 db.ts 包装层契约
import { afterEach, describe, expect, it, vi } from "vitest";
import { createMockTauriDb } from "./mockTauriDb";
import { mockInvoke } from "../lib/mock";
import { beginActiveWriteSession, endActiveWriteSession } from "../lib/sessionFence";
import { tauri } from "../lib/db";
import { createIdentitySessionController } from "../lib/identitySession";
import { readFetchMessage } from "../lib/readConversation";
import { resetWebDbConnection, webDbInvoke } from "../lib/webDb";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(() => Promise.reject(new Error("no-tauri-in-web-test"))),
}));

interface MockIdxSpec {
  name: string;
  keyPath: string;
}
interface MockStore {
  keyPath?: string;
  autoIncrement?: boolean;
  seq: number;
  data: Map<IDBValidKey, unknown>;
  indexes: Map<string, MockIdxSpec>;
}
interface MockStats {
  storeGetAll: number;
  storeGetAllKeys: number;
  storeGetAllKeysCount: number;
  storeGet: number;
  storeOpenCursor: number;
  storeCursorSteps: number;
  storeOpenKeyCursor: number;
  storeKeyCursorSteps: number;
  indexOpenCursor: Record<string, number>;
  indexCursorSteps: number;
  indexOpenKeyCursor: Record<string, number>;
  indexKeyCursorSteps: number;
  indexGetAllKeys: Record<string, number>;
  indexGetAllKeysCount: number;
  continuePrimaryKeyCalls: number;
}

const ALL_INDEXES: MockIdxSpec[] = [
  { name: "by_contact", keyPath: "contactId" },
  { name: "by_group", keyPath: "groupId" },
  { name: "by_msg_id", keyPath: "msgId" },
];
const FPR_A = "a".repeat(40);
const FPR_B = "b".repeat(40);

const mkMsg = (overrides: Record<string, unknown> = {}) => ({
  contactId: 1 as number | null,
  groupId: null as string | null,
  direction: "in",
  body: "body",
  msgId: "M",
  blocks: [] as string[],
  signatureOk: true,
  status: "local",
  senderFpr: FPR_A,
  createdAt: 100,
  ...overrides,
});

const isValidKey = (v: unknown): v is IDBValidKey =>
  (typeof v === "number" && !Number.isNaN(v)) || typeof v === "string";

const cmpKey = (a: IDBValidKey, b: IDBValidKey) => {
  const rank = (typeof a === "number" ? 0 : 1) - (typeof b === "number" ? 0 : 1);
  if (rank !== 0) return rank;
  return a < b ? -1 : a > b ? 1 : 0;
};

interface FakeRange {
  lower?: IDBValidKey;
  upper?: IDBValidKey;
  lowerOpen?: boolean;
  upperOpen?: boolean;
  includes: (k: IDBValidKey) => boolean;
}

function installFakeKeyRange() {
  const make = (lower?: IDBValidKey, upper?: IDBValidKey, lowerOpen = false, upperOpen = false): FakeRange => ({
    lower,
    upper,
    lowerOpen,
    upperOpen,
    includes(k: IDBValidKey) {
      if (lower !== undefined) {
        const c = cmpKey(k, lower);
        if (lowerOpen ? c <= 0 : c < 0) return false;
      }
      if (upper !== undefined) {
        const c = cmpKey(k, upper);
        if (upperOpen ? c >= 0 : c > 0) return false;
      }
      return true;
    },
  });
  (globalThis as unknown as { IDBKeyRange?: unknown }).IDBKeyRange = {
    only: (v: IDBValidKey) => make(v, v, false, false),
    bound: (l: IDBValidKey, u: IDBValidKey, lo = false, uo = false) => make(l, u, lo, uo),
    upperBound: (u: IDBValidKey, uo = false) => make(undefined, u, false, uo),
  };
}

function installPaginatedMockIDB(opts?: {
  disableContinuePrimaryKey?: boolean;
  throwOnContinuePrimaryKey?: boolean;
  disableOpenCursor?: boolean;
  indexes?: MockIdxSpec[];
  onCursorStep?: (source: string, pk: IDBValidKey) => void;
}) {
  installFakeKeyRange();
  const dbs = new Map<string, Map<string, MockStore>>();
  const stats: MockStats = {
    storeGetAll: 0,
    storeGetAllKeys: 0,
    storeGetAllKeysCount: 0,
    storeGet: 0,
    storeOpenCursor: 0,
    storeCursorSteps: 0,
    storeOpenKeyCursor: 0,
    storeKeyCursorSteps: 0,
    indexOpenCursor: {},
    indexCursorSteps: 0,
    indexOpenKeyCursor: {},
    indexKeyCursorSteps: 0,
    indexGetAllKeys: {},
    indexGetAllKeysCount: 0,
    continuePrimaryKeyCalls: 0,
  };
  const resetStats = () => {
    stats.storeGetAll = 0;
    stats.storeGetAllKeys = 0;
    stats.storeGetAllKeysCount = 0;
    stats.storeGet = 0;
    stats.storeOpenCursor = 0;
    stats.storeCursorSteps = 0;
    stats.storeOpenKeyCursor = 0;
    stats.storeKeyCursorSteps = 0;
    stats.indexOpenCursor = {};
    stats.indexCursorSteps = 0;
    stats.indexOpenKeyCursor = {};
    stats.indexKeyCursorSteps = 0;
    stats.indexGetAllKeys = {};
    stats.indexGetAllKeysCount = 0;
    stats.continuePrimaryKeyCalls = 0;
  };
  let lastDb = "";
  const ensure = (stores: Map<string, MockStore>, name: string, o?: { keyPath?: string; autoIncrement?: boolean }) => {
    let st = stores.get(name);
    if (!st) stores.set(name, (st = { keyPath: o?.keyPath, autoIncrement: o?.autoIncrement, seq: 0, data: new Map(), indexes: new Map() }));
    return st;
  };
  const getMap = (name: string) => ensure(dbs.get(lastDb)!, name).data;

  const makeCursorReq = (
    sourceLabel: string,
    entriesFn: () => Array<[IDBValidKey, unknown]>,
    keyOnly: boolean,
    allowJump: boolean,
    direction: IDBCursorDirection = "next",
    indexKeyPath?: string,
  ) => {
    const req = {
      result: null as unknown as IDBCursorWithValue | null,
      error: null as DOMException | null,
      onsuccess: null as ((e: Event) => void) | null,
      onerror: null as ((e: Event) => void) | null,
    };
    let entries = direction === "prev" || direction === "prevunique" ? [...entriesFn()].reverse() : entriesFn();
    if (indexKeyPath) {
      entries = [...entries].sort((a, b) => {
        const ka = (a[1] as Record<string, unknown>)[indexKeyPath] as IDBValidKey;
        const kb = (b[1] as Record<string, unknown>)[indexKeyPath] as IDBValidKey;
        const c = cmpKey(ka, kb);
        if (c !== 0) return direction === "prev" || direction === "prevunique" ? -c : c;
        const p = cmpKey(a[0], b[0]);
        return direction === "prev" || direction === "prevunique" ? -p : p;
      });
    }
    if (direction === "nextunique" || direction === "prevunique") {
      const seenKeys: Array<[IDBValidKey, unknown]> = [];
      let prevKey: IDBValidKey | undefined;
      let hasPrev = false;
      for (const entry of entries) {
        const ek = indexKeyPath ? ((entry[1] as Record<string, unknown>)[indexKeyPath] as IDBValidKey) : entry[0];
        if (!hasPrev || cmpKey(ek, prevKey!) !== 0) {
          hasPrev = true;
          prevKey = ek;
          seenKeys.push(entry);
        }
      }
      entries = seenKeys;
    }
    let idx = 0;
    const emit = () => {
      queueMicrotask(() => {
        if (idx >= entries.length) {
          req.result = null;
          req.onsuccess?.({} as Event);
          return;
        }
        const [pk, val] = entries[idx];
        const key = indexKeyPath ? ((val as Record<string, unknown>)[indexKeyPath] as IDBValidKey) : pk;
        if (sourceLabel === "store") stats.storeCursorSteps += 1;
        else if (sourceLabel === "store_key") stats.storeKeyCursorSteps += 1;
        else if (keyOnly) stats.indexKeyCursorSteps += 1;
        else stats.indexCursorSteps += 1;
        opts?.onCursorStep?.(sourceLabel, pk);
        const cursor: Record<string, unknown> = {
          key,
          primaryKey: pk,
          ...(keyOnly ? {} : { value: structuredClone(val) }),
          continue: () => {
            idx += 1;
            emit();
          },
          ...(allowJump && !opts?.disableContinuePrimaryKey
            ? {
                continuePrimaryKey: (targetKey: IDBValidKey, targetPk: IDBValidKey) => {
                  stats.continuePrimaryKeyCalls += 1;
                  if (opts?.throwOnContinuePrimaryKey) {
                    throw new DOMException("unsupported", "InvalidAccessError");
                  }
                  let nextIdx = idx + 1;
                  while (nextIdx < entries.length) {
                    const [npk, nval] = entries[nextIdx];
                    const nkey = indexKeyPath ? ((nval as Record<string, unknown>)[indexKeyPath] as IDBValidKey) : npk;
                    if (cmpKey(nkey, targetKey) > 0 || (cmpKey(nkey, targetKey) === 0 && cmpKey(npk, targetPk) >= 0)) break;
                    nextIdx += 1;
                  }
                  idx = nextIdx;
                  emit();
                },
              }
            : {}),
        };
        req.result = cursor as unknown as IDBCursorWithValue;
        req.onsuccess?.({} as Event);
      });
    };
    emit();
    return req as unknown as IDBRequest<IDBCursorWithValue | null>;
  };

  (globalThis as unknown as { indexedDB?: unknown }).indexedDB = {
    open(name: string) {
      lastDb = name;
      const req = {
        result: null as unknown as IDBDatabase,
        error: null as DOMException | null,
        transaction: null as unknown as IDBTransaction,
        onupgradeneeded: null as ((e: Event) => void) | null,
        onsuccess: null as ((e: Event) => void) | null,
        onerror: null as ((e: Event) => void) | null,
        onblocked: null as ((e: Event) => void) | null,
      };
      queueMicrotask(() => {
        const isNew = !dbs.has(name);
        if (isNew) dbs.set(name, new Map());
        const stores = dbs.get(name)!;
        const makeTx = () => {
          let aborted = false;
          const schedule = <T,>(fn: () => T): IDBRequest<T> => {
            const r = { result: undefined as unknown as T, error: null as DOMException | null, onsuccess: null as ((e: Event) => void) | null, onerror: null as ((e: Event) => void) | null };
            queueMicrotask(() => {
              if (aborted) {
                r.error = new DOMException("aborted", "AbortError");
                r.onerror?.({} as Event);
                return;
              }
              try {
                r.result = fn();
                r.onsuccess?.({} as Event);
              } catch (e) {
                r.error = e as DOMException;
                r.onerror?.({} as Event);
              }
            });
            return r as unknown as IDBRequest<T>;
          };
          const tx = {
            error: null as DOMException | null,
            oncomplete: null as (() => void) | null,
            onerror: null as (() => void) | null,
            onabort: null as (() => void) | null,
            abort: () => {
              aborted = true;
              tx.onabort?.();
            },
            objectStore(s: string) {
              const st = stores.get(s)!;
              const sorted = () => [...st.data.entries()].sort((a, b) => cmpKey(a[0], b[0]));
              const matchRange = (entries: Array<[IDBValidKey, unknown]>, q?: FakeRange | IDBValidKey, keyPath?: string) =>
                entries.filter(([pk, v]) => {
                  const k = keyPath ? ((v as Record<string, unknown>)[keyPath] as IDBValidKey) : pk;
                  if (!isValidKey(k)) return false;
                  if (q === undefined || q === null) return true;
                  if (typeof q === "object" && "includes" in q) return q.includes(k);
                  return cmpKey(k, q) === 0;
                });
              return {
                indexNames: { contains: (n: string) => st.indexes.has(n) },
                index(n: string) {
                  const spec = st.indexes.get(n);
                  if (!spec) throw new DOMException("missing", "NotFoundError");
                  return {
                    keyPath: spec.keyPath,
                    getAll: (q?: FakeRange | IDBValidKey) => schedule(() => matchRange(sorted(), q, spec.keyPath).map(([, v]) => structuredClone(v))),
                    getAllKeys: (q?: FakeRange | IDBValidKey, count?: number) =>
                      schedule(() => {
                        const rows = matchRange(sorted(), q, spec.keyPath).map(([pk]) => pk);
                        const sliced = count !== undefined ? rows.slice(0, count) : rows;
                        if (s === "messages") {
                          stats.indexGetAllKeys[n] = (stats.indexGetAllKeys[n] ?? 0) + 1;
                          stats.indexGetAllKeysCount += sliced.length;
                        }
                        return sliced;
                      }),
                    count: (q?: FakeRange | IDBValidKey) => schedule(() => matchRange(sorted(), q, spec.keyPath).length),
                    ...(opts?.disableOpenCursor
                      ? {}
                      : {
                          openCursor: (q?: FakeRange | IDBValidKey, dir: IDBCursorDirection = "next") => {
                            if (s === "messages") stats.indexOpenCursor[n] = (stats.indexOpenCursor[n] ?? 0) + 1;
                            return makeCursorReq(n, () => matchRange(sorted(), q, spec.keyPath), false, true, dir, spec.keyPath);
                          },
                          openKeyCursor: (q?: FakeRange | IDBValidKey, dir: IDBCursorDirection = "next") => {
                            if (s === "messages") stats.indexOpenKeyCursor[n] = (stats.indexOpenKeyCursor[n] ?? 0) + 1;
                            return makeCursorReq(`${n}_key`, () => matchRange(sorted(), q, spec.keyPath), true, true, dir, spec.keyPath);
                          },
                        }),
                  };
                },
                get: (k: IDBValidKey) => schedule(() => { if (s === "messages") stats.storeGet += 1; return st.data.has(k) ? structuredClone(st.data.get(k)) : undefined; }),
                getAll: () => schedule(() => { if (s === "messages") stats.storeGetAll += 1; return sorted().map(([, v]) => structuredClone(v)); }),
                getAllKeys: (q?: FakeRange | IDBValidKey, count?: number) =>
                  schedule(() => {
                    const rows = matchRange(sorted(), q).map(([pk]) => pk);
                    const sliced = count !== undefined ? rows.slice(0, count) : rows;
                    if (s === "messages") {
                      stats.storeGetAllKeys += 1;
                      stats.storeGetAllKeysCount += sliced.length;
                    }
                    return sliced;
                  }),
                count: () => schedule(() => st.data.size),
                put: (v: unknown, k?: IDBValidKey) => schedule(() => {
                  const copy = structuredClone(v);
                  const key = st.keyPath ? ((copy as Record<string, unknown>)[st.keyPath] as IDBValidKey) : (k as IDBValidKey);
                  if (st.autoIncrement && typeof key === "number" && key > st.seq) st.seq = key;
                  st.data.set(key, copy);
                  return key;
                }),
                add: (v: Record<string, unknown>) => schedule(() => {
                  const copy = structuredClone(v);
                  let key = st.keyPath ? (copy[st.keyPath] as IDBValidKey | undefined) : undefined;
                  if (key === undefined && st.autoIncrement) { key = ++st.seq; if (st.keyPath) copy[st.keyPath] = key; }
                  st.data.set(key as IDBValidKey, copy);
                  return key as IDBValidKey;
                }),
                delete: (k: IDBValidKey) => schedule(() => { st.data.delete(k); return undefined; }),
                clear: () => schedule(() => { st.data.clear(); return undefined; }),
                ...(opts?.disableOpenCursor
                  ? {}
                  : {
                      openCursor: (q?: FakeRange | IDBValidKey, dir: IDBCursorDirection = "next") => {
                        if (s === "messages") stats.storeOpenCursor += 1;
                        return makeCursorReq("store", () => matchRange(sorted(), q), false, false, dir);
                      },
                      openKeyCursor: (q?: FakeRange | IDBValidKey, dir: IDBCursorDirection = "next") => {
                        if (s === "messages") stats.storeOpenKeyCursor += 1;
                        return makeCursorReq("store_key", () => matchRange(sorted(), q), true, false, dir);
                      },
                    }),
              };
            },
          };
          setTimeout(() => { if (!aborted) tx.oncomplete?.(); }, 5);
          return tx;
        };
        const db = {
          onversionchange: null as (() => void) | null,
          objectStoreNames: { contains: (s: string) => stores.has(s) },
          createObjectStore(s: string, o?: { keyPath?: string; autoIncrement?: boolean }) {
            const st = ensure(stores, s, o);
            return {
              createIndex(n: string, kp: string) {
                const allow = opts?.indexes === undefined || opts.indexes.some((i) => i.name === n);
                if (allow) st.indexes.set(n, { name: n, keyPath: kp });
                return {};
              },
            };
          },
          close: () => {},
          transaction: () => makeTx(),
        } as unknown as IDBDatabase;
        req.result = db;
        if (isNew) {
          req.transaction = makeTx() as unknown as IDBTransaction;
          req.onupgradeneeded?.({} as Event);
        }
        req.onsuccess?.({} as Event);
      });
      return req;
    },
  };
  return { stats, resetStats, getMap };
}

async function seedIdentity(name = "P1", fpr = FPR_A) {
  return webDbInvoke<{ workspaceEpoch: string }>("identity_create_if_empty", {
    identity: { name, email: "", publicKey: "PUB", privateKey: "PRIV", fingerprint: fpr, curve: "curve25519", hasPassphrase: false, pqKeys: "ENC", createdAt: 1 },
  });
}

describe("SQLite / IndexedDB 消息分页读取（db.ts + webDb.ts）", () => {
  afterEach(async () => {
    await resetWebDbConnection();
    delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
    delete (globalThis as unknown as { IDBKeyRange?: unknown }).IDBKeyRange;
    if (typeof localStorage !== "undefined") localStorage.clear();
  });

  it.each(["same", "switched", "unchanged"])("附件点查等待维护提交，仅在同一会话代次推进后重试一次 (%s)", async (scenario) => {
    installPaginatedMockIDB();
    const { workspaceEpoch } = await seedIdentity();
    const session = createIdentitySessionController();
    session.setUnlocked(true);
    const token = session.activateWriteSession();
    session.setWorkspaceEpoch("before-commit");
    const finish = session.beginMaintenanceCommit();
    const reads = vi.spyOn(tauri, "messagesListPage");
    try {
      const target = await webDbInvoke<{ id: number }>("message_add", {
        message: mkMsg({ contactId: 1, msgId: "target", createdAt: 100 }),
      });
      await webDbInvoke("message_add", { message: mkMsg({ contactId: 1, msgId: "next", createdAt: 200 }) });
      const result = readFetchMessage(1, target.id, session).catch((error: unknown) => error);
      await vi.waitFor(() => expect(reads.mock.settledResults[0]?.type).toBe("rejected"));
      expect(reads).toHaveBeenCalledTimes(1);
      if (scenario === "switched") session.activateWriteSession();
      if (scenario !== "unchanged") session.setWorkspaceEpoch(workspaceEpoch);
      finish();
      const outcome = await result;
      if (scenario === "same") {
        expect(outcome).toMatchObject([{ id: target.id, msgId: "target" }]);
        expect(reads).toHaveBeenCalledTimes(2);
        expect(reads).toHaveBeenLastCalledWith(1, {
          afterId: target.id - 1, maxId: target.id, limit: 1, expectedEpoch: workspaceEpoch, expectedSessionToken: token,
        });
      } else {
        expect(String(outcome)).toMatch(/工作区代次|身份状态|WORKSPACE_EPOCH_MISMATCH/);
        expect(reads).toHaveBeenCalledTimes(1);
      }
    } finally {
      finish();
      reads.mockRestore();
      session.revokeWriteSession();
    }
  });

  it("私聊/群聊/未归属使用稳定 id 游标与高水位分页，隔离新写入与删除，0 次 store.getAll", async () => {
    const mock = installPaginatedMockIDB();
    const { workspaceEpoch } = await seedIdentity();
    const tok = beginActiveWriteSession();
    try {
      const c1 = await webDbInvoke<{ id: number }>("contact_add", { contact: { name: "C1", publicKey: "PK", fingerprint: FPR_B, verified: false, createdAt: 1 } });
      await webDbInvoke("group_upsert", { group: { id: "g1", name: "G1", creator: FPR_A, members: [FPR_A], createdAt: 1 } });

      // 空库首页
      mock.resetStats();
      const empty = await tauri.messagesListPage(c1.id, { limit: 2, expectedEpoch: workspaceEpoch, expectedSessionToken: tok });
      expect(empty).toEqual({ items: [], nextAfterId: null, hasMore: false, maxId: 0, workspaceEpoch });
      expect(mock.stats.storeGetAll).toBe(0);

      const d1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: c1.id, msgId: "D1", createdAt: 500 }) });
      const g1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: null, groupId: "g1", msgId: "G1", createdAt: 300 }) });
      const u1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: null, msgId: "U1", createdAt: 200 }) });
      const d2 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: c1.id, msgId: "D2", createdAt: 100 }) });
      const d3 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: c1.id, msgId: "D3", createdAt: 300 }) });
      const g2 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: null, groupId: "g1", msgId: "G2", createdAt: 150 }) });
      const d4 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: c1.id, msgId: "D4", createdAt: 200 }) });
      const g3 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: null, groupId: "g1", msgId: "G3", createdAt: 50 }) });
      const d5 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: c1.id, msgId: "D5", createdAt: 50 }) });
      // contactId=0、groupId=""、缺字段未归属及非法 NaN contactId
      const dZero = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 0, msgId: "D0", createdAt: 1 }) });
      const gEmpty = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: null, groupId: "", msgId: "G0", createdAt: 2 }) });
      const msgMap = mock.getMap("messages");
      msgMap.set(50, { id: 50, direction: "in", body: "u-missing", msgId: "U2", blocks: [], signatureOk: true, status: "local", senderFpr: FPR_A, createdAt: 10 });
      msgMap.set(51, mkMsg({ id: 51, contactId: Number.NaN, msgId: "NAN" }));
      msgMap.set(52, mkMsg({ id: 52, contactId: null, msgId: "U3", createdAt: 5 }));

      // DM 分页（验证 continuePrimaryKey 跳跃 + 高水位排除后续写入 + 页间删除）
      mock.resetStats();
      const p1 = await tauri.messagesListPage(c1.id, { limit: 2, expectedEpoch: workspaceEpoch, expectedSessionToken: tok });
      expect(p1.items.map((m) => m.id)).toEqual([d1.id, d2.id]);
      expect(p1.hasMore).toBe(true);
      expect(p1.nextAfterId).toBe(d2.id);
      expect(p1.maxId).toBe(52);
      expect(mock.stats.storeGetAll).toBe(0);
      expect(mock.stats.indexOpenCursor.by_contact).toBe(1);
      expect(mock.stats.storeOpenKeyCursor).toBe(1);

      // 显式写入 id=53 (> maxId=52) 模拟分页期间并发到达的新消息
      msgMap.set(53, mkMsg({ id: 53, contactId: c1.id, msgId: "D_LATE", createdAt: 999 }));
      await webDbInvoke("message_delete", { id: d3.id });

      const p2 = await tauri.messagesListPage(c1.id, {
        afterId: p1.nextAfterId,
        maxId: p1.maxId,
        limit: 2,
        expectedEpoch: p1.workspaceEpoch,
        expectedSessionToken: tok,
      });
      expect(p2.items.map((m) => m.id)).toEqual([d4.id, d5.id]);
      expect(p2.hasMore).toBe(false);
      expect(p2.nextAfterId).toBeNull();
      expect(mock.stats.storeGetAll).toBe(0);
      expect(mock.stats.continuePrimaryKeyCalls).toBe(1);

      // contactId=0 / NaN / 群聊（含空串） / 未归属（跳过 NaN 行并按 id 升序返回 null + 缺字段）
      expect((await tauri.messagesListPage(0, { maxId: p1.maxId, limit: 5 })).items.map((m) => m.id)).toEqual([dZero.id]);
      expect((await tauri.messagesListPage(Number.NaN, { maxId: p1.maxId, expectedEpoch: workspaceEpoch })).items).toEqual([]);
      const gp1 = await tauri.messagesListByGroupPage("g1", { maxId: p1.maxId, limit: 2, expectedEpoch: workspaceEpoch, expectedSessionToken: tok });
      expect(gp1.items.map((m) => m.id)).toEqual([g1.id, g2.id]);
      expect(gp1.hasMore).toBe(true);
      const gp2 = await tauri.messagesListByGroupPage("g1", { afterId: gp1.nextAfterId, maxId: gp1.maxId, limit: 2 });
      expect(gp2.items.map((m) => m.id)).toEqual([g3.id]);
      expect(gp2.hasMore).toBe(false);
      expect((await tauri.messagesListByGroupPage("", { maxId: p1.maxId, limit: 5 })).items.map((m) => m.id)).toEqual([gEmpty.id]);

      mock.resetStats();
      const up1 = await tauri.messagesListPage(null, { maxId: p1.maxId, limit: 2, expectedEpoch: workspaceEpoch, expectedSessionToken: tok });
      expect(up1.items.map((m) => m.id)).toEqual([u1.id, 50]);
      expect(up1.items[1].channel).toBeNull();
      expect(up1.hasMore).toBe(true);
      const up2 = await tauri.messagesListPage(null, { afterId: up1.nextAfterId, maxId: up1.maxId, limit: 2, expectedEpoch: workspaceEpoch, expectedSessionToken: tok });
      expect(up2.items.map((m) => m.id)).toEqual([52]);
      expect(up2.hasMore).toBe(false);
      expect(mock.stats.storeGetAll).toBe(0);
      expect(mock.stats.storeGetAllKeysCount).toBe(0);
      expect(mock.stats.indexGetAllKeysCount).toBe(0);
      expect(mock.stats.indexKeyCursorSteps).toBeGreaterThan(0);

      // 参数校验与钳制 + afterId >= maxId
      await expect(tauri.messagesListPage(c1.id, { limit: -1 })).rejects.toThrow(/分页大小/);
      await expect(tauri.messagesListPage(c1.id, { afterId: 1.5 })).rejects.toThrow(/游标/);
      expect((await tauri.messagesListPage(c1.id, { limit: 0, maxId: p1.maxId })).items).toHaveLength(1);
      expect((await tauri.messagesListPage(c1.id, { afterId: p1.maxId, maxId: p1.maxId })).items).toEqual([]);
      expect((await tauri.messagesListPage(c1.id, { maxId: p1.maxId, expectedEpoch: "wrong-ep" }).catch((e: Error) => e.message))).toMatch(/epoch|变更|变化/i);
    } finally {
      endActiveWriteSession(tok);
    }
  });

  it("兼容回退：缺索引走主键游标、continuePrimaryKey 报错退回顺序推进、无 openCursor 最小替身、游标中途吊销会话与跨身份隔离", async () => {
    // 1. 缺索引 -> 回退 store.openCursor，0 次 store.getAll
    const noIdx = installPaginatedMockIDB({ indexes: [] });
    await seedIdentity("NoIdx");
    const m1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 5, msgId: "N1" }) });
    await webDbInvoke("message_add", { message: mkMsg({ contactId: null, msgId: "NU1" }) });
    const m2 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 5, msgId: "N2" }) });
    noIdx.resetStats();
    const np1 = await tauri.messagesListPage(5, { limit: 1 });
    const np2 = await tauri.messagesListPage(5, { afterId: np1.nextAfterId, maxId: np1.maxId, limit: 1 });
    expect([np1.items[0].id, np2.items[0].id]).toEqual([m1.id, m2.id]);
    expect((await tauri.messagesListPage(null, { limit: 5 })).items.map((m) => m.msgId)).toEqual(["NU1"]);
    expect(noIdx.stats.storeGetAll).toBe(0);
    expect(noIdx.stats.storeOpenCursor).toBeGreaterThanOrEqual(3);
    await resetWebDbConnection();

    // 2. continuePrimaryKey 抛出 InvalidAccessError 时自动退回顺序推进
    installPaginatedMockIDB({ throwOnContinuePrimaryKey: true });
    await seedIdentity("NoJump");
    const j1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 3, msgId: "J1" }) });
    const j2 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 3, msgId: "J2" }) });
    const jp1 = await tauri.messagesListPage(3, { limit: 1 });
    const jp2 = await tauri.messagesListPage(3, { afterId: jp1.nextAfterId, maxId: jp1.maxId, limit: 1 });
    expect([jp1.items[0].id, jp2.items[0].id]).toEqual([j1.id, j2.id]);
    await resetWebDbConnection();

    // 3. 无 openCursor 最小替身兼容回退
    installPaginatedMockIDB({ disableOpenCursor: true });
    await seedIdentity("Legacy");
    const l1 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 4, msgId: "L1" }) });
    const l2 = await webDbInvoke<{ id: number }>("message_add", { message: mkMsg({ contactId: 4, msgId: "L2" }) });
    const lp1 = await tauri.messagesListPage(4, { limit: 1 });
    const lp2 = await tauri.messagesListPage(4, { afterId: lp1.nextAfterId, maxId: lp1.maxId, limit: 1 });
    expect([lp1.items[0].id, lp2.items[0].id]).toEqual([l1.id, l2.id]);
    await resetWebDbConnection();

    // 4. 游标回调中途吊销 sessionToken 立即中止，切身份档案后无法复用旧 epoch 跨身份读
    let revokeOnce: (() => void) | null = null;
    installPaginatedMockIDB({ onCursorStep: (src) => { if (src === "by_contact") revokeOnce?.(); } });
    const idA = await seedIdentity("ProfileA", FPR_A);
    await webDbInvoke("message_add", { message: mkMsg({ contactId: 1, msgId: "A1" }) });
    await webDbInvoke("message_add", { message: mkMsg({ contactId: 1, msgId: "A2" }) });
    const tokA = beginActiveWriteSession();
    revokeOnce = () => {
      revokeOnce = null;
      endActiveWriteSession(tokA);
    };
    await expect(
      tauri.messagesListPage(1, { limit: 2, expectedEpoch: idA.workspaceEpoch, expectedSessionToken: tokA }),
    ).rejects.toThrow(/锁定|切换|中止/);

    const profB = await webDbInvoke<{ id: string }>("profile_create", { label: "ProfileB" });
    await webDbInvoke("profile_switch", { profileId: profB.id, rendererId: "r1" });
    await seedIdentity("ProfileB", FPR_B);
    await expect(
      tauri.messagesListPage(1, { limit: 2, expectedEpoch: idA.workspaceEpoch }),
    ).rejects.toThrow(/epoch|变更|变化/i);
  });

  it("mockTauriDb 与 demo mock.ts 分页行为、channel 归一化和守卫与生产端一致", async () => {
    const mock = createMockTauriDb();
    mock.db.workspaceEpoch = "ep-mock-1";
    const init = (await mock.invoke("core_pgp_init_session")) as { rendererId: string; floor: number };
    const rid = init.rendererId;
    const gen = init.floor;
    await mock.invoke("message_add", { message: mkMsg({ contactId: 1, msgId: "M1", createdAt: 500, channel: undefined }), expectedEpoch: "ep-mock-1" });
    await mock.invoke("message_add", { message: mkMsg({ contactId: null, groupId: "g1", msgId: "MG1", createdAt: 300 }), expectedEpoch: "ep-mock-1" });
    await mock.invoke("message_add", { message: mkMsg({ contactId: null, msgId: "MU1", createdAt: 200 }), expectedEpoch: "ep-mock-1" });
    const m2 = (await mock.invoke("message_add", { message: mkMsg({ contactId: 1, msgId: "M2", createdAt: 100 }), expectedEpoch: "ep-mock-1" })) as { id: number };
    const m3 = (await mock.invoke("message_add", { message: mkMsg({ contactId: 1, msgId: "M3", createdAt: 200 }), expectedEpoch: "ep-mock-1" })) as { id: number };

    const tok = beginActiveWriteSession();
    try {
      const p1 = (await mock.invoke("messages_list_page", {
        contactId: 1,
        limit: 2,
        expectedEpoch: "ep-mock-1",
        expectedSessionToken: tok,
        rendererId: rid,
        lockGen: gen,
      })) as { items: Array<{ id: number; channel: string | null }>; nextAfterId: number | null; hasMore: boolean; maxId: number; workspaceEpoch: string };
      expect(p1.items.map((x) => x.id)).toEqual([1, m2.id]);
      expect(p1.items[0].channel).toBeNull();
      expect(p1.hasMore).toBe(true);
      expect(p1.nextAfterId).toBe(m2.id);
      expect(p1.workspaceEpoch).toBe("ep-mock-1");

      // 并发新增高于高水位应被隔离
      await mock.invoke("message_add", { message: mkMsg({ contactId: 1, msgId: "M_LATE", createdAt: 999 }) });
      const p2 = (await mock.invoke("messages_list_page", {
        contactId: 1,
        afterId: p1.nextAfterId,
        maxId: p1.maxId,
        limit: 2,
        expectedEpoch: p1.workspaceEpoch,
        expectedSessionToken: tok,
        rendererId: rid,
        lockGen: gen,
      })) as { items: Array<{ id: number }>; nextAfterId: number | null; hasMore: boolean };
      expect(p2.items.map((x) => x.id)).toEqual([m3.id]);
      expect(p2.hasMore).toBe(false);
      expect(p2.nextAfterId).toBeNull();

      expect(((await mock.invoke("messages_list_by_group_page", { groupId: "g1", maxId: p1.maxId, limit: 5 })) as { items: unknown[] }).items).toHaveLength(1);
      expect(((await mock.invoke("messages_list_page", { contactId: null, maxId: p1.maxId, limit: 5 })) as { items: unknown[] }).items).toHaveLength(1);

      // 守卫校验：半套参数、旧代次、错误 epoch、无效 limit/afterId
      await expect(mock.invoke("messages_list_page", { contactId: 1, rendererId: rid })).rejects.toThrow(/守卫|不完整/);
      await expect(mock.invoke("messages_list_page", { contactId: 1, lockGen: gen })).rejects.toThrow(/守卫|不完整/);
      await expect(mock.invoke("messages_list_page", { contactId: 1, expectedEpoch: "wrong" })).rejects.toThrow(/WORKSPACE_EPOCH_MISMATCH/);
      await expect(mock.invoke("messages_list_page", { contactId: 1, limit: -1 })).rejects.toThrow(/分页大小/);
      await expect(mock.invoke("messages_list_page", { contactId: 1, afterId: 1.5 })).rejects.toThrow(/游标/);
      await expect(mock.invoke("messages_list_page", { contactId: 1, rendererId: "other", lockGen: gen })).rejects.toThrow();
    } finally {
      endActiveWriteSession(tok);
    }
    await expect(mock.invoke("messages_list_page", { contactId: 1, expectedSessionToken: tok })).rejects.toThrow(/锁定|切换|中止/);

    // demo mock.ts 分页校验：必须复用 identity_gate_status 的真实 workspaceEpoch（默认 demo-1 或重置后的新代次）
    const gate0 = await mockInvoke<{ workspaceEpoch: string }>("identity_gate_status");
    expect(gate0.workspaceEpoch).toBeTruthy();
    const dmDemo = await mockInvoke<{ items: Array<{ id: number; channel: string | null }>; hasMore: boolean; nextAfterId: number | null; maxId: number; workspaceEpoch: string }>(
      "messages_list_page",
      { contactId: 1, limit: 1, expectedEpoch: gate0.workspaceEpoch },
    );
    expect(dmDemo.workspaceEpoch).toBe(gate0.workspaceEpoch);
    expect(dmDemo.maxId).toBeGreaterThanOrEqual(0);
    if (dmDemo.items.length > 0) expect(dmDemo.items[0].channel).toBeNull();
    const grpDemo = await mockInvoke<{ items: unknown[]; hasMore: boolean; workspaceEpoch: string }>(
      "messages_list_by_group_page",
      { groupId: "g_none", limit: 5, expectedEpoch: gate0.workspaceEpoch },
    );
    expect(grpDemo).toMatchObject({ items: [], hasMore: false, workspaceEpoch: gate0.workspaceEpoch });
    await expect(mockInvoke("messages_list_page", { contactId: 1, expectedEpoch: "wrong-demo-ep" })).rejects.toThrow(/WORKSPACE_EPOCH_MISMATCH/);
    const resetDemo = await mockInvoke<{ workspaceEpoch: string }>("settings_batch_set_guarded", {
      entries: [],
      expectedEpoch: gate0.workspaceEpoch,
      advanceEpoch: true,
    });
    expect(resetDemo.workspaceEpoch).not.toBe(gate0.workspaceEpoch);
    await expect(mockInvoke("messages_list_page", { contactId: 1, expectedEpoch: gate0.workspaceEpoch })).rejects.toThrow(/WORKSPACE_EPOCH_MISMATCH/);
    const dmAfterReset = await mockInvoke<{ workspaceEpoch: string }>("messages_list_page", { contactId: 1, limit: 1, expectedEpoch: resetDemo.workspaceEpoch });
    expect(dmAfterReset.workspaceEpoch).toBe(resetDemo.workspaceEpoch);
  });

  it("未归属分页总键数回归：全未归属/全已归属/少量未归属/交错混合与 >512 会话回退均为线性且不反序列化已归属消息", async () => {
    const collectAllUnassigned = async (limit: number, epoch: string, tok?: number) => {
      const ids: number[] = [];
      let afterId: number | null = null;
      let maxId: number | null = null;
      let pages = 0;
      for (;;) {
        const p = await tauri.messagesListPage(null, { afterId, maxId, limit, expectedEpoch: epoch, expectedSessionToken: tok });
        pages += 1;
        if (maxId === null) maxId = p.maxId;
        for (const m of p.items) ids.push(m.id);
        if (!p.hasMore) break;
        afterId = p.nextAfterId;
      }
      return { ids, pages };
    };

    // 1. 2000 条全未归属（0 条已归属）以 256/页翻完：总键数 ~2000（旧实现 ~9000），零索引键枚举
    const allUn = installPaginatedMockIDB();
    const ep1 = (await seedIdentity("AllUn")).workspaceEpoch;
    const unMap1 = allUn.getMap("messages");
    for (let i = 1; i <= 2000; i++) unMap1.set(i, mkMsg({ id: i, contactId: null, msgId: `U${i}`, createdAt: i }));
    allUn.resetStats();
    const r1 = await collectAllUnassigned(256, ep1);
    expect(r1.ids).toHaveLength(2000);
    expect(r1.ids[0]).toBe(1);
    expect(r1.ids[1999]).toBe(2000);
    expect(allUn.stats.storeGetAll).toBe(0);
    expect(allUn.stats.storeGetAllKeysCount).toBe(0);
    expect(allUn.stats.indexGetAllKeysCount).toBe(0);
    expect(allUn.stats.indexKeyCursorSteps).toBe(0);
    expect(allUn.stats.storeCursorSteps).toBeLessThanOrEqual(2020);
    await resetWebDbConnection();

    // 2. 2000 条全已归属（5 联系人，0 未归属）：0 次正文反序列化（storeGet=0, storeCursorSteps=0），总键数线性
    const allAssigned = installPaginatedMockIDB();
    const ep2 = (await seedIdentity("AllAssigned")).workspaceEpoch;
    const map2 = allAssigned.getMap("messages");
    for (let i = 1; i <= 2000; i++) map2.set(i, mkMsg({ id: i, contactId: (i % 5) + 1, msgId: `A${i}`, createdAt: i }));
    allAssigned.resetStats();
    const r2 = await collectAllUnassigned(256, ep2);
    expect(r2.ids).toEqual([]);
    expect(allAssigned.stats.storeGet).toBe(0);
    expect(allAssigned.stats.storeCursorSteps).toBe(0);
    expect(allAssigned.stats.storeGetAll).toBe(0);
    expect(allAssigned.stats.storeGetAllKeysCount).toBe(0);
    expect(allAssigned.stats.indexGetAllKeysCount).toBe(0);
    expect(allAssigned.stats.storeKeyCursorSteps).toBeLessThanOrEqual(2050);
    expect(allAssigned.stats.indexKeyCursorSteps).toBeLessThanOrEqual(2200);
    await resetWebDbConnection();

    // 3. 1995 条已归属 + 5 条尾部未归属：仅反序列化 5 条正文
    const fewUn = installPaginatedMockIDB();
    const ep3 = (await seedIdentity("FewUn")).workspaceEpoch;
    const map3 = fewUn.getMap("messages");
    for (let i = 1; i <= 1995; i++) map3.set(i, mkMsg({ id: i, contactId: (i % 5) + 1, msgId: `FA${i}`, createdAt: i }));
    for (let i = 1996; i <= 2000; i++) map3.set(i, mkMsg({ id: i, contactId: null, msgId: `FU${i}`, createdAt: i }));
    fewUn.resetStats();
    const r3 = await collectAllUnassigned(256, ep3);
    expect(r3.ids).toEqual([1996, 1997, 1998, 1999, 2000]);
    expect(fewUn.stats.storeGet).toBe(5);
    expect(fewUn.stats.storeCursorSteps).toBe(0);
    expect(fewUn.stats.storeGetAllKeysCount).toBe(0);
    expect(fewUn.stats.indexGetAllKeysCount).toBe(0);
    await resetWebDbConnection();

    // 4. 2000 条未归属与 2000 条已归属（5 联系人）交错混合，256/页翻完：总范围键数与总索引键数均呈线性（远低于二次方重复枚举）
    const mixed = installPaginatedMockIDB();
    const ep4 = (await seedIdentity("Mixed")).workspaceEpoch;
    const map4 = mixed.getMap("messages");
    for (let i = 1; i <= 4000; i++) {
      const unassigned = i % 2 === 1;
      map4.set(i, mkMsg({ id: i, contactId: unassigned ? null : ((i / 2) % 5) + 1, msgId: `MX${i}`, createdAt: i }));
    }
    mixed.resetStats();
    const r4 = await collectAllUnassigned(256, ep4);
    expect(r4.ids).toHaveLength(2000);
    expect(r4.ids[0]).toBe(1);
    expect(r4.ids[1999]).toBe(3999);
    expect(mixed.stats.storeGetAll).toBe(0);
    expect(mixed.stats.storeGetAllKeysCount).toBe(0);
    expect(mixed.stats.indexGetAllKeysCount).toBe(0);
    expect(mixed.stats.storeGet).toBe(2007);
    expect(mixed.stats.storeKeyCursorSteps).toBeLessThanOrEqual(4500);
    expect(mixed.stats.indexKeyCursorSteps).toBeLessThanOrEqual(4500);
    await resetWebDbConnection();

    // 5. 超过 512 个不同会话回退路径：仍使用有界窗口主键游标（storeGetAllKeysCount=0），不反序列化已归属正文
    const manyScopes = installPaginatedMockIDB();
    const ep5 = (await seedIdentity("ManyScopes")).workspaceEpoch;
    const map5 = manyScopes.getMap("messages");
    for (let i = 1; i <= 520; i++) map5.set(i, mkMsg({ id: i, contactId: i, msgId: `SC${i}`, createdAt: i }));
    for (let i = 521; i <= 1120; i++) map5.set(i, mkMsg({ id: i, contactId: null, msgId: `SU${i}`, createdAt: i }));
    manyScopes.resetStats();
    const r5 = await collectAllUnassigned(256, ep5);
    expect(r5.ids).toHaveLength(600);
    expect(manyScopes.stats.storeGetAll).toBe(0);
    expect(manyScopes.stats.storeGetAllKeysCount).toBe(0);
    expect(manyScopes.stats.storeGet).toBe(602);
    expect(manyScopes.stats.storeKeyCursorSteps).toBeLessThanOrEqual(1200);
    await resetWebDbConnection();

    // 6. 在 store_key / by_contact_key 游标推进期间吊销会话令牌立即中止
    let revokeInKeyCursor: (() => void) | null = null;
    const revMock = installPaginatedMockIDB({
      onCursorStep: (src) => {
        if (src === "by_contact_key") revokeInKeyCursor?.();
      },
    });
    const ep6 = (await seedIdentity("RevKey")).workspaceEpoch;
    const map6 = revMock.getMap("messages");
    map6.set(1, mkMsg({ id: 1, contactId: 1, msgId: "RK1" }));
    map6.set(2, mkMsg({ id: 2, contactId: null, msgId: "RU1" }));
    const tok6 = beginActiveWriteSession();
    revokeInKeyCursor = () => {
      revokeInKeyCursor = null;
      endActiveWriteSession(tok6);
    };
    await expect(tauri.messagesListPage(null, { limit: 5, expectedEpoch: ep6, expectedSessionToken: tok6 })).rejects.toThrow(/锁定|切换|中止/);
  });
});
