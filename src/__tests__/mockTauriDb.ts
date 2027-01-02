// 内存版 Tauri Invoke 替身（与 src-tauri/src/db.rs、lib.rs 及 src/lib/webDb.ts 全部命令语义保持严格一致）
import * as openpgp from "openpgp";
import { assertActiveWriteSession, assertRequiredWriteSession } from "../lib/sessionFence";
import {
  isOutgoingStatusDowngrade,
  isValidMessageStatus,
  normalizeMessageChannelStrict,
  normalizeMessageEndpointId,
  normalizeMessageEndpointIdStrict,
  REPLACE_ROLLED_BACK_PREFIX,
  validateAllowedOldStatuses,
  validateMessageAddContract,
  validateReplacementChannelStatusPair,
} from "../lib/messageDbContract";
import {
  buildBundle,
  createKeyring,
  isSupportedKeyringEncAlg,
  issueCert,
  issueRevocation,
  protectKeyringWebCrypto,
  pruneExpiredRetiringEpochs,
  rotateKeyring,
  unb64,
  unprotectKeyringDetailedWebCrypto,
  validatePqKeyringStructure,
  type BundleV2,
  type Cert,
  type PqKeyring,
  type Revocation,
} from "../lib/bundle";
import {
  decryptLocalAttachmentChunkDetailed,
  decryptLocalString,
  deriveLocalDek,
  encryptLocalAttachmentChunk,
  encryptLocalString,
  zeroizeBytes,
} from "../lib/localCrypto";
import {
  PENDING_PQ_HANDLE_PREFIX,
  pqPublicMetaFromKeyring,
  STORED_PQ_SENTINEL,
  type PqPublicMeta,
} from "../lib/pqSession";
import { openSealV2, sealV2, type SealContext, type SealV2 } from "../lib/seal";
import {
  createPrimaryPassphraseVerifierArgon2id,
  createWipeVerifierArgon2id,
  deriveArgon2idBytes,
  FAILED_UNLOCK_COUNT_KEY,
  FAILED_WIPE_LIMIT_KEY,
  inspectWipeVerifier,
  MAX_WIPE_PBKDF2_ITERS,
  MIN_WIPE_PBKDF2_ITERS,
  parseFailedWipeLimit,
} from "../lib/wipeProtection";
import {
  hasNativeCoreBridge,
  PENDING_KEY_HANDLE_PREFIX,
  STORED_KEY_SENTINEL,
} from "../lib/pgp";
import type {
  AttachmentVerifiedMeta,
  Contact,
  Group,
  Identity,
  Message,
  PartialMessage,
  PersistedFileTransfer,
  ProfileSummary,
  ReplacementContactInput,
  SecurityPosture,
  SettingEntry,
} from "../lib/types";

export interface MockTauriDb {
  identity: Identity | null;
  workspaceEpoch: string;
  contacts: Contact[];
  groups: Group[];
  messages: Message[];
  partials: PartialMessage[];
  fileTransfers: Map<string, PersistedFileTransfer>;
  settings: Map<string, string>;
  attChunks: Map<string, Uint8Array>;
  attFiles: Map<string, Uint8Array>;
  attVerified: Set<string>;
  /** 显式未校验标记（与 db.rs `<fid>.unverified` / webDb `verified: false` 对齐；既不在 attVerified 也不在 attUnverified 表示旧版 v26.12.15 存量附件） */
  attUnverified: Set<string>;
  attMeta: Map<string, AttachmentVerifiedMeta>;
  nextContactId: number;
  nextMsgId: number;
  failNextIdentityGate?: Error | null;
  /** R6-7: 模拟事务删后插入回滚，用于端到端验证 [REPLACE_ROLLED_BACK] 映射与原行完好保留 */
  failNextReplaceRollback?: string | null;
  /** Rust 驻留 PGP 会话存储的可观测非敏感诊断快照（与 PgpSessionStore 同构） */
  pgpSessionStatus: () => {
    unlocked: boolean;
    fingerprint: string | null;
    minValidGen: number;
    sessionRev: number;
    stagedCount: number;
    pendingKeyCount: number;
    activeRendererId: string | null;
  };
  /** Rust 驻留 PQ 会话存储的可观测非敏感诊断快照（与 PqSessionStore 同构） */
  pqSessionStatus: () => {
    unlocked: boolean;
    meta: PqPublicMeta | null;
    minValidGen: number;
    pqSessionRev: number;
    stagedCount: number;
    pendingKeyCount: number;
  };
  /** 记录通过原生 export_identity_private_key_to_path 直接落盘的私钥文件内容（仅用于测试断言） */
  exportedPrivateKeyFiles: Map<string, string>;
}

function strictB64ToU8(raw: string): Uint8Array {
  if (!raw) return new Uint8Array(0);
  if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    throw new Error("非规范 Base64 输入");
  }
  const bin = atob(raw);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (u8ToB64(out) !== raw) throw new Error("Base64 填充位非规范");
  return out;
}

function isMockOpenPgpEmail(s: string): boolean {
  const parts = s.split("@");
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  return Boolean(local && domain && !/\s/.test(local) && !/\s/.test(domain));
}

function parseMockUserId(uid?: { userID?: string; name?: string; email?: string } | null): { name: string; email: string } {
  const fallbackName = (uid?.name ?? "").trim();
  const fallbackEmail = (uid?.email ?? "").trim();
  if (fallbackName || fallbackEmail) {
    return { name: fallbackName, email: fallbackEmail };
  }
  const raw = (uid?.userID ?? "").trim();
  if (!raw) return { name: "", email: "" };
  const lt = raw.indexOf("<");
  const gt = raw.lastIndexOf(">");
  if (lt >= 0 && gt > lt) {
    const inside = raw.slice(lt + 1, gt);
    if (isMockOpenPgpEmail(inside)) {
      const before = raw.slice(0, lt).trim();
      const lp = before.indexOf("(");
      const rp = before.lastIndexOf(")");
      const name = lp >= 0 && rp > lp ? before.slice(0, lp).trim() : before;
      return { name, email: inside };
    }
  }
  if (isMockOpenPgpEmail(raw)) return { name: "", email: raw };
  if (raw.endsWith(")")) {
    const lp = raw.indexOf("(");
    if (lp >= 0) {
      const before = raw.slice(0, lp).trim();
      if (before) return { name: before, email: "" };
    }
  }
  return { name: raw, email: "" };
}

function mockKeyIdHex(kid: unknown): string | null {
  if (!kid) return null;
  const bytes = (kid as { bytes?: unknown }).bytes;
  if (typeof bytes === "string") {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes.charCodeAt(i).toString(16).padStart(2, "0");
    return s.toUpperCase();
  }
  try {
    return String(kid);
  } catch {
    return null;
  }
}

function isMockWrongPassphraseError(err: unknown): boolean {
  const seen = new Set<unknown>();
  let cur: unknown = err;
  while (cur && typeof cur === "object" && !seen.has(cur)) {
    seen.add(cur);
    const msg = String((cur as { message?: unknown }).message ?? "").toLowerCase();
    if (msg.includes("incorrect key passphrase") || msg.includes("incorrect passphrase")) {
      return true;
    }
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

async function mockPbkdf2Sha256(input: string, salt: Uint8Array, iters: number): Promise<Uint8Array> {
  const raw = new TextEncoder().encode(input);
  const km = await crypto.subtle.importKey("raw", raw as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

function mockConstTimeEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function mockSafetyNumberV1(fprA: string, fprB: string): Promise<string> {
  const a = fprA.toLowerCase().replace(/\s/g, "");
  const b = fprB.toLowerCase().replace(/\s/g, "");
  const [first, second] = [a, b].sort();
  const input = new TextEncoder().encode(first + second);
  const h1 = new Uint8Array(await crypto.subtle.digest("SHA-256", input as unknown as ArrayBuffer));
  const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", h1 as unknown as ArrayBuffer));
  const buf = new Uint8Array(64);
  buf.set(h1, 0);
  buf.set(h2, 32);
  const groups: string[] = [];
  for (let g = 0; g < 12; g++) {
    let v = 0n;
    for (let i = 0; i < 5; i++) v = (v << 8n) | BigInt(buf[g * 5 + i]);
    groups.push((v % 100000n).toString().padStart(5, "0"));
  }
  return groups.join(" ");
}

function b64ToU8(raw: string): Uint8Array {
  if (!raw) return new Uint8Array(0);
  const bin = atob(raw);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function u8ToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export function createMockTauriDb(): {
  db: MockTauriDb;
  invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
  reset: () => void;
} {
  let pgpActiveRendererId: string | null = null;
  let pgpMinValidGen = 0;
  let pgpMaxSeenGen = 0;
  let pgpSessionRev = 0;
  let pgpStageSeq = 0;
  let pgpHandleSeq = 0;
  let pgpPendingSeq = 0;
  let pgpRendererSeq = 0;
  let pgpActive: {
    key: openpgp.PrivateKey;
    fingerprint: string;
    rendererId: string;
    lockGen: number;
    sessionRev: number;
    stageSeq: number;
    commitToken: string;
  } | null = null;
  const pgpStaged = new Map<
    string,
    {
      key: openpgp.PrivateKey;
      fingerprint: string;
      rendererId: string;
      lockGen: number;
      stageSeq: number;
      requestId: string;
    }
  >();
  const pgpPendingKeys = new Map<string, { armor: string; rendererId: string; lockGen: number }>();
  const pgpCancelledStageRequests = new Set<string>();
  const pgpInFlightStageRequests = new Set<string>();
  let pgpInFlightPending = 0;

  // Phase 4: Synchronized Rust-resident PqSessionStore mirror
  let pqSessionRev = 0;
  let pqStageSeq = 0;
  let pqHandleSeq = 0;
  let pqPendingSeq = 0;
  let pqInFlightPending = 0;
  let pqActive: {
    keyring: PqKeyring;
    localDek: Uint8Array;
    meta: PqPublicMeta;
    rendererId: string;
    lockGen: number;
    sessionRev: number;
    stageSeq: number;
    commitToken: string;
  } | null = null;
  const pqStaged = new Map<
    string,
    {
      keyring: PqKeyring;
      localDek: Uint8Array;
      meta: PqPublicMeta;
      rendererId: string;
      lockGen: number;
      stageSeq: number;
      requestId: string;
    }
  >();
  const pqPendingKeys = new Map<string, { storedJson: string; rendererId: string; lockGen: number }>();
  const pqCancelledStageRequests = new Set<string>();
  const pqInFlightStageRequests = new Set<string>();

  const clearAllPqState = () => {
    if (pqActive) {
      zeroizeBytes(pqActive.localDek);
      pqActive = null;
    }
    for (const s of pqStaged.values()) zeroizeBytes(s.localDek);
    pqStaged.clear();
    pqPendingKeys.clear();
    pqCancelledStageRequests.clear();
  };

  const beginPqPendingIssuance = (rid: string, lockGen: number): { rid: string; lockGen: number } => {
    ensureRendererAndGen(rid, lockGen);
    if (pqPendingKeys.size + pqInFlightPending >= 64) {
      throw new Error("待提交 PQ 密钥环句柄数量已达上限");
    }
    pqInFlightPending += 1;
    return { rid, lockGen };
  };

  const finishPqPendingIssuance = (resv: { rid: string; lockGen: number }, storedJson: string | null): string | null => {
    pqInFlightPending = Math.max(0, pqInFlightPending - 1);
    if (storedJson === null) return null;
    if (pgpActiveRendererId !== resv.rid || resv.lockGen < pgpMinValidGen) {
      throw new Error("会话锁定代次已过期，已丢弃待提交 PQ 密钥环句柄");
    }
    if (pqPendingKeys.size >= 64) {
      throw new Error("待提交 PQ 密钥环句柄数量已达上限");
    }
    const token = `${PENDING_PQ_HANDLE_PREFIX}mock_${++pqPendingSeq}`;
    pqPendingKeys.set(token, { storedJson, rendererId: resv.rid, lockGen: resv.lockGen });
    return token;
  };

  const resolvePqRefForAuth = (rid: string, lockGen: number, pqRef: string): string => {
    ensureRendererAndGen(rid, lockGen);
    if (pqRef === STORED_PQ_SENTINEL) {
      if (!db.identity) throw new Error("本机身份不存在或已被清理");
      if (!db.identity.pqKeys) throw new Error("本机身份不存在已存储的 PQ 密钥环");
      return db.identity.pqKeys;
    }
    if (pqRef.startsWith(PENDING_PQ_HANDLE_PREFIX)) {
      const entry = pqPendingKeys.get(pqRef);
      if (!entry || entry.rendererId !== rid || entry.lockGen < pgpMinValidGen) {
        throw new Error("待提交 PQ 句柄不存在或已释放");
      }
      return entry.storedJson;
    }
    return pqRef;
  };

  const resolvePqTarget = (
    rid: string,
    lockGen: number,
    rawPqSessionRev: unknown,
    rawHandleId: unknown,
  ): { keyring: PqKeyring; localDek: Uint8Array; checkStillValid: () => void } => {
    ensureRendererAndGen(rid, lockGen);
    const hasRev = rawPqSessionRev !== undefined && rawPqSessionRev !== null;
    const hasHid = typeof rawHandleId === "string" && rawHandleId.length > 0;
    if (hasRev === hasHid) {
      throw new Error("必须且仅能指定活动 PQ 会话修订号或暂存句柄之一");
    }
    if (hasRev) {
      const rev = Number(rawPqSessionRev);
      if (
        !Number.isSafeInteger(rev) ||
        !pqActive ||
        pqActive.rendererId !== rid ||
        pqActive.lockGen !== lockGen ||
        pqActive.sessionRev !== rev
      ) {
        throw new Error("PQ 会话未解锁或代次/修订号不匹配");
      }
      const kr = pqActive.keyring;
      const dek = new Uint8Array(pqActive.localDek);
      return {
        keyring: kr,
        localDek: dek,
        checkStillValid: () => {
          if (
            pgpActiveRendererId !== rid ||
            lockGen < pgpMinValidGen ||
            !pqActive ||
            pqActive.rendererId !== rid ||
            pqActive.lockGen !== lockGen ||
            pqActive.sessionRev !== rev
          ) {
            throw new Error("操作期间 PQ 会话已锁定或变更，结果已丢弃");
          }
        },
      };
    }
    const hid = String(rawHandleId);
    const entry = pqStaged.get(hid);
    if (!entry || entry.rendererId !== rid || entry.lockGen !== lockGen) {
      throw new Error("PQ 暂存句柄不存在或已释放");
    }
    const stageSeq = entry.stageSeq;
    const kr = entry.keyring;
    const dek = new Uint8Array(entry.localDek);
    return {
      keyring: kr,
      localDek: dek,
      checkStillValid: () => {
        const after = pqStaged.get(hid);
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !after ||
          after.rendererId !== rid ||
          after.lockGen !== lockGen ||
          after.stageSeq !== stageSeq
        ) {
          throw new Error("操作期间 PQ 暂存句柄已释放或会话已锁定，结果已丢弃");
        }
      },
    };
  };

  const ensureRenderer = (rid: unknown): string => {
    if (typeof rid !== "string" || !rid || rid !== pgpActiveRendererId) {
      throw new Error("渲染进程会话标识无效或已过期，请重新初始化会话");
    }
    return rid;
  };

  const ensureRendererAndGen = (rid: unknown, rawLockGen: unknown): { rid: string; lockGen: number } => {
    const validRid = ensureRenderer(rid);
    const lockGen = Number(rawLockGen);
    if (!Number.isSafeInteger(lockGen) || lockGen < 0) {
      throw new Error("无效的 lockGen");
    }
    if (lockGen < pgpMinValidGen) {
      throw new Error("会话锁定代次已过期，操作已拒绝");
    }
    pgpMaxSeenGen = Math.max(pgpMaxSeenGen, lockGen);
    return { rid: validRid, lockGen };
  };

  const ensureActiveSessionFingerprint = (
    rid: unknown,
    rawLockGen: unknown,
    rawSessionRev: unknown,
  ): string => {
    const { rid: validRid, lockGen } = ensureRendererAndGen(rid, rawLockGen);
    const sessionRev = Number(rawSessionRev);
    if (
      !Number.isSafeInteger(sessionRev) ||
      !pgpActive ||
      pgpActive.rendererId !== validRid ||
      pgpActive.lockGen !== lockGen ||
      pgpActive.sessionRev !== sessionRev
    ) {
      throw new Error("私钥未解锁或会话代次/修订号不匹配");
    }
    return pgpActive.fingerprint;
  };

  const beginPendingIssuance = (rid: string, lockGen: number): { rid: string; lockGen: number } => {
    ensureRendererAndGen(rid, lockGen);
    if (pgpPendingKeys.size + pgpInFlightPending >= 64) {
      throw new Error("待提交私钥句柄数量已达上限");
    }
    pgpInFlightPending += 1;
    return { rid, lockGen };
  };

  const finishPendingIssuance = (resv: { rid: string; lockGen: number }, armor: string | null): string | null => {
    pgpInFlightPending = Math.max(0, pgpInFlightPending - 1);
    if (armor === null) return null;
    if (pgpActiveRendererId !== resv.rid || resv.lockGen < pgpMinValidGen) {
      throw new Error("密钥操作期间会话已锁定或重载，已安全丢弃待提交私钥句柄");
    }
    if (pgpPendingKeys.size >= 64) {
      throw new Error("待提交私钥句柄数量已达上限");
    }
    const token = `${PENDING_KEY_HANDLE_PREFIX}mock_${++pgpPendingSeq}`;
    pgpPendingKeys.set(token, { armor, rendererId: resv.rid, lockGen: resv.lockGen });
    return token;
  };

  const resolveKeyRefForAuth = (rid: string, lockGen: number, rawRef: string): string => {
    ensureRendererAndGen(rid, lockGen);
    if (rawRef === STORED_KEY_SENTINEL) {
      if (!db.identity) throw new Error("本机身份不存在或已被清理");
      return db.identity.privateKey;
    }
    if (rawRef.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
      const entry = pgpPendingKeys.get(rawRef);
      if (!entry || entry.rendererId !== rid || entry.lockGen < pgpMinValidGen) {
        throw new Error("待提交私钥句柄不存在或已释放");
      }
      return entry.armor;
    }
    return rawRef;
  };

  const resolveEphemeralOrPendingOnly = (
    rid: string,
    lockGen: number,
    rawRef: string,
  ): { armor: string; isPending: boolean } => {
    ensureRendererAndGen(rid, lockGen);
    if (rawRef === STORED_KEY_SENTINEL) {
      throw new Error("禁止通过临时私钥接口访问已存储身份私钥，请使用已解锁的活动会话接口");
    }
    if (rawRef.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
      const entry = pgpPendingKeys.get(rawRef);
      if (!entry || entry.rendererId !== rid || entry.lockGen < pgpMinValidGen) {
        throw new Error("待提交私钥句柄不存在或已释放");
      }
      return { armor: entry.armor, isPending: true };
    }
    return { armor: rawRef, isPending: false };
  };

  const prepareIdentityForStore = (
    incoming: Identity,
    expectedRid?: string,
    expectedLockGen?: number,
  ): Identity => {
    if (!hasNativeCoreBridge()) return { ...incoming };
    let resolvedPrivateKey = incoming.privateKey;
    if (incoming.privateKey === STORED_KEY_SENTINEL) {
      if (!db.identity) throw new Error("本地不存在已保存的身份私钥，无法保留占位引用");
      resolvedPrivateKey = db.identity.privateKey;
    } else if (incoming.privateKey.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
      const targetRid = expectedRid ?? pgpActiveRendererId;
      if (!targetRid || targetRid !== pgpActiveRendererId) {
        throw new Error("待提交私钥句柄不属于当前活动会话");
      }
      if (expectedLockGen !== undefined && expectedLockGen < pgpMinValidGen) {
        throw new Error("会话锁定代次已过期，拒绝解析待提交私钥句柄");
      }
      const entry = pgpPendingKeys.get(incoming.privateKey);
      if (!entry || entry.rendererId !== targetRid || entry.lockGen < pgpMinValidGen) {
        throw new Error("待提交私钥句柄不存在或已释放");
      }
      resolvedPrivateKey = entry.armor;
    }

    let resolvedPqKeys = incoming.pqKeys ?? null;
    if (resolvedPqKeys === STORED_PQ_SENTINEL) {
      if (!db.identity?.pqKeys) throw new Error("本地不存在已保存的 PQ 密钥环，无法保留占位引用");
      resolvedPqKeys = db.identity.pqKeys;
    } else if (typeof resolvedPqKeys === "string" && resolvedPqKeys.startsWith(PENDING_PQ_HANDLE_PREFIX)) {
      const targetRid = expectedRid ?? pgpActiveRendererId;
      if (!targetRid || targetRid !== pgpActiveRendererId) {
        throw new Error("待提交 PQ 句柄不属于当前活动会话");
      }
      if (expectedLockGen !== undefined && expectedLockGen < pgpMinValidGen) {
        throw new Error("会话锁定代次已过期，拒绝解析待提交 PQ 句柄");
      }
      const entry = pqPendingKeys.get(resolvedPqKeys);
      if (!entry || entry.rendererId !== targetRid || entry.lockGen < pgpMinValidGen) {
        throw new Error("待提交 PQ 句柄不存在或已释放");
      }
      resolvedPqKeys = entry.storedJson;
    }

    return { ...incoming, privateKey: resolvedPrivateKey, pqKeys: resolvedPqKeys };
  };

  const redactIdentityIfNative = (id: Identity): Identity => {
    if (!hasNativeCoreBridge()) return { ...id };
    return {
      ...id,
      revokedAt: id.revokedAt ?? null,
      privateKey: STORED_KEY_SENTINEL,
      pqKeys: id.pqKeys ? STORED_PQ_SENTINEL : null,
    };
  };

  const lockAllPgpNow = (): { floor: number; sessionRev: number; pqSessionRev: number } => {
    const nextFloor = Math.max(pgpMinValidGen, pgpMaxSeenGen) + 1;
    pgpMinValidGen = nextFloor;
    pgpMaxSeenGen = nextFloor;
    pgpSessionRev += 1;
    pgpActive = null;
    pgpStaged.clear();
    pgpPendingKeys.clear();
    pgpCancelledStageRequests.clear();
    pqSessionRev += 1;
    clearAllPqState();
    return { floor: nextFloor, sessionRev: pgpSessionRev, pqSessionRev };
  };

  const db: MockTauriDb = {
    identity: null,
    workspaceEpoch: "",
    contacts: [],
    groups: [],
    messages: [],
    partials: [],
    fileTransfers: new Map(),
    settings: new Map(),
    attChunks: new Map(),
    attFiles: new Map(),
    attVerified: new Set(),
    attUnverified: new Set(),
    attMeta: new Map(),
    nextContactId: 1,
    nextMsgId: 1,
    failNextIdentityGate: null,
    exportedPrivateKeyFiles: new Map(),
    pgpSessionStatus: () => ({
      unlocked: pgpActive !== null,
      fingerprint: pgpActive?.fingerprint ?? null,
      minValidGen: pgpMinValidGen,
      sessionRev: pgpSessionRev,
      stagedCount: pgpStaged.size,
      pendingKeyCount: pgpPendingKeys.size,
      activeRendererId: pgpActiveRendererId,
    }),
    pqSessionStatus: () => ({
      unlocked: pqActive !== null,
      meta: pqActive?.meta ?? null,
      minValidGen: pgpMinValidGen,
      pqSessionRev,
      stagedCount: pqStaged.size,
      pendingKeyCount: pqPendingKeys.size,
    }),
  };

  let epochSeq = 0;
  const nextEpoch = () => `ep-${++epochSeq}-${Date.now()}`;

  const ensureEpochMatches = (expected: unknown, requireNonEmpty = false) => {
    const exp = typeof expected === "string" ? expected.trim() : "";
    if (exp === "__EMPTY__") {
      if (db.identity !== null) {
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，已中止空工作区清理重试");
      }
      return;
    }
    if (requireNonEmpty && !exp) {
      throw new Error("缺少有效的工作区代次（expectedEpoch）");
    }
    if (exp && exp !== db.workspaceEpoch) {
      throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变化，已拒绝过期写入");
    }
  };

  interface ProfileBucket {
    identity: Identity | null;
    workspaceEpoch: string;
    contacts: Contact[];
    groups: Group[];
    messages: Message[];
    partials: PartialMessage[];
    fileTransfers: Map<string, PersistedFileTransfer>;
    settings: Map<string, string>;
    attChunks: Map<string, Uint8Array>;
    attFiles: Map<string, Uint8Array>;
    attVerified: Set<string>;
    attUnverified: Set<string>;
    attMeta: Map<string, AttachmentVerifiedMeta>;
    nextContactId: number;
    nextMsgId: number;
  }

  const createEmptyBucket = (): ProfileBucket => ({
    identity: null,
    workspaceEpoch: "",
    contacts: [],
    groups: [],
    messages: [],
    partials: [],
    fileTransfers: new Map(),
    settings: new Map(),
    attChunks: new Map(),
    attFiles: new Map(),
    attVerified: new Set(),
    attUnverified: new Set(),
    attMeta: new Map(),
    nextContactId: 1,
    nextMsgId: 1,
  });

  const PROFILE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
  let activeProfileId = "default";
  let profileSeq = 0;
  let profiles: ProfileSummary[] = [
    { id: "default", label: "默认身份", fingerprintPrefix: null, createdAt: Date.now(), lastUsedAt: Date.now() },
  ];
  const profileBuckets = new Map<string, ProfileBucket>([["default", createEmptyBucket()]]);

  const syncDbToActiveBucket = () => {
    profileBuckets.set(activeProfileId, {
      identity: db.identity,
      workspaceEpoch: db.workspaceEpoch,
      contacts: db.contacts,
      groups: db.groups,
      messages: db.messages,
      partials: db.partials,
      fileTransfers: db.fileTransfers,
      settings: db.settings,
      attChunks: db.attChunks,
      attFiles: db.attFiles,
      attVerified: db.attVerified,
      attUnverified: db.attUnverified,
      attMeta: db.attMeta,
      nextContactId: db.nextContactId,
      nextMsgId: db.nextMsgId,
    });
  };

  const loadBucketIntoDb = (profileId: string) => {
    const b = profileBuckets.get(profileId) ?? createEmptyBucket();
    profileBuckets.set(profileId, b);
    db.identity = b.identity;
    db.workspaceEpoch = b.workspaceEpoch;
    db.contacts = b.contacts;
    db.groups = b.groups;
    db.messages = b.messages;
    db.partials = b.partials;
    db.fileTransfers = b.fileTransfers;
    db.settings = b.settings;
    db.attChunks = b.attChunks;
    db.attFiles = b.attFiles;
    db.attVerified = b.attVerified;
    db.attUnverified = b.attUnverified;
    db.attMeta = b.attMeta;
    db.nextContactId = b.nextContactId;
    db.nextMsgId = b.nextMsgId;
  };

  const reset = () => {
    db.identity = null;
    db.workspaceEpoch = "";
    db.contacts = [];
    db.groups = [];
    db.messages = [];
    db.partials = [];
    db.fileTransfers = new Map();
    db.settings = new Map();
    db.attChunks = new Map();
    db.attFiles = new Map();
    db.attVerified = new Set();
    db.attUnverified = new Set();
    db.attMeta = new Map();
    db.nextContactId = 1;
    db.nextMsgId = 1;
    syncDbToActiveBucket();
    db.nextContactId = 1;
    db.nextMsgId = 1;
    db.failNextIdentityGate = null;
  };

  const streams = new Map<number, number>();
  let nextStream = 1;
  const invoke = async (cmd: string, args: Record<string, unknown> = {}): Promise<unknown> => {
    switch (cmd) {
      case "profile_list":
        return {
          activeProfileId,
          profiles: profiles.map((p) => ({ ...p })),
        };
      case "profile_create": {
        if (profiles.length >= 16) throw new Error("最多支持同时保存 16 个本地身份档案");
        const id = `p_${(++profileSeq).toString(16).padStart(12, "0")}`;
        const ts = Date.now();
        const label =
          typeof args.label === "string" && args.label.trim()
            ? args.label.trim().slice(0, 64)
            : `身份 ${profiles.length + 1}`;
        const summary: ProfileSummary = { id, label, fingerprintPrefix: null, createdAt: ts, lastUsedAt: ts };
        profiles.push(summary);
        profileBuckets.set(id, createEmptyBucket());
        return { ...summary };
      }
      case "profile_switch": {
        const targetId = String(args.profileId ?? "");
        if (!PROFILE_ID_RE.test(targetId)) throw new Error("身份档案 ID 格式无效");
        const found = profiles.find((p) => p.id === targetId);
        if (!found) throw new Error(`目标身份档案不存在: ${targetId}`);
        syncDbToActiveBucket();
        const locked = lockAllPgpNow();
        streams.clear();
        activeProfileId = targetId;
        found.lastUsedAt = Date.now();
        loadBucketIntoDb(targetId);
        return {
          activeProfileId,
          profiles: profiles.map((p) => ({ ...p })),
          lockGen: locked.floor,
        };
      }
      case "profile_update_meta": {
        const targetId = String(args.profileId ?? "");
        if (!PROFILE_ID_RE.test(targetId)) throw new Error("身份档案 ID 格式无效");
        const found = profiles.find((p) => p.id === targetId);
        if (!found) throw new Error(`身份档案不存在: ${targetId}`);
        if (typeof args.label === "string" && args.label.trim()) {
          found.label = args.label.trim().slice(0, 64);
        }
        if (typeof args.fingerprintPrefix === "string") {
          const clean = args.fingerprintPrefix.replace(/[^0-9a-fA-F]/g, "").slice(0, 16).toLowerCase();
          found.fingerprintPrefix = clean || null;
        }
        return { ...found };
      }
      case "profile_delete": {
        const targetId = String(args.profileId ?? "");
        if (!PROFILE_ID_RE.test(targetId)) throw new Error("身份档案 ID 格式无效");
        if (targetId === "default") {
          throw new Error("默认身份档案受保护，不可直接移除；如需清空该身份数据，请在设置中执行清除本机数据");
        }
        if (!profiles.some((p) => p.id === targetId)) throw new Error(`目标身份档案不存在: ${targetId}`);
        syncDbToActiveBucket();
        const deletingActive = activeProfileId === targetId;
        let lockGen = pgpMinValidGen;
        if (deletingActive) {
          const locked = lockAllPgpNow();
          lockGen = locked.floor;
          streams.clear();
        }
        profileBuckets.delete(targetId);
        const remaining = profiles.filter((p) => p.id !== targetId);
        const ts = Date.now();
        profiles = remaining;
        if (deletingActive) {
          const nextId = remaining.find((p) => p.id === "default")?.id ?? remaining[0].id;
          activeProfileId = nextId;
          const nextEntry = remaining.find((p) => p.id === nextId);
          if (nextEntry) nextEntry.lastUsedAt = ts;
          loadBucketIntoDb(nextId);
        }
        return {
          activeProfileId,
          profiles: profiles.map((p) => ({ ...p })),
          lockGen,
        };
      }
      case "security_posture": {
        const posture: SecurityPosture = {
          ramEncryptedCustody: true,
          kdfDefault: "ARGON2ID",
          coreDumpDisabled: true,
          dumpableDisabled: false,
          debuggerAttachBlocked: false,
          mlockSupported: true,
          backupExcluded: true,
          keystoreBackend: "macos_keychain",
        };
        return posture;
      }
      case "core_get_platform_info":
        return { os: "android", arch: "aarch64" };
      case "write_text_file":
        return null;
      case "export_stream_open": {
        const handle = nextStream++;
        streams.set(handle, 0);
        return handle;
      }
      case "export_stream_write":
      case "export_stream_finish":
      case "export_stream_abort": {
        const handle = Number(args.handleId);
        if (cmd === "export_stream_abort") {
          streams.delete(handle);
          return null;
        }
        const bytes = streams.get(handle);
        if (bytes === undefined) throw new Error("导出流句柄不存在或已关闭");
        if (cmd === "export_stream_write") {
          const total = bytes + b64ToU8(String(args.dataB64)).length;
          streams.set(handle, total);
          return total;
        }
        streams.delete(handle);
        if (args.expectedBytes != null && args.expectedBytes !== bytes) throw new Error("导出长度不符");
        return bytes;
      }
      case "attachment_save_to_path": {
        const file = db.attFiles.get(String(args.fileId));
        if (!file || db.attUnverified.has(String(args.fileId))) throw new Error("附件不存在或未验证");
        return file.byteLength;
      }
      case "identity_gate_status": {
        if (db.failNextIdentityGate) {
          const e = db.failNextIdentityGate;
          db.failNextIdentityGate = null;
          throw e;
        }
        if (db.identity && !db.workspaceEpoch) {
          db.workspaceEpoch = nextEpoch();
          db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        }
        return {
          exists: db.identity !== null,
          hasPassphrase: Boolean(db.identity?.hasPassphrase),
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "identity_get":
        return db.identity ? redactIdentityIfNative(db.identity) : null;
      case "identity_save": {
        ensureEpochMatches(args.expectedEpoch, false);
        const incoming = prepareIdentityForStore(args.identity as Identity);
        if (db.identity && db.identity.fingerprint.toLowerCase() !== incoming.fingerprint.toLowerCase()) {
          throw new Error("本机已存在其他身份，拒绝覆盖不同密钥环（请先显式清空原数据）");
        }
        if (db.identity?.pqKeys && !incoming.pqKeys) {
          throw new Error("拒绝将已存在的抗量子密钥环覆盖为空");
        }
        db.identity = { ...incoming };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return redactIdentityIfNative(db.identity);
      }
      case "identity_create_if_empty": {
        if (db.identity !== null) {
          throw new Error("本机已存在身份，已拒绝覆盖创建");
        }
        db.identity = prepareIdentityForStore(args.identity as Identity);
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { identity: redactIdentityIfNative(db.identity), workspaceEpoch: db.workspaceEpoch };
      }
      case "identity_update_guarded": {
        if (!db.identity) throw new Error("身份不存在");
        ensureEpochMatches(args.expectedEpoch, true);
        const incoming = prepareIdentityForStore(args.identity as Identity);
        if (db.identity.fingerprint.toLowerCase() !== incoming.fingerprint.toLowerCase()) {
          throw new Error("拒绝以不同指纹覆盖既有身份");
        }
        if (db.identity.pqKeys && !incoming.pqKeys) {
          throw new Error("拒绝将已存在的抗量子密钥环覆盖为空");
        }
        db.identity = { ...incoming };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { identity: redactIdentityIfNative(db.identity), workspaceEpoch: db.workspaceEpoch };
      }
      case "restore_full_backup_atomic": {
        if (db.identity !== null) {
          throw new Error("本机已存在身份，拒绝覆盖恢复备份");
        }
        const identity = prepareIdentityForStore(args.identity as Identity);
        const settingsEntries = args.settingsEntries as SettingEntry[];
        for (const s of settingsEntries) {
          db.settings.set(s.key, s.value);
        }
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, "0");
        db.identity = { ...identity };
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return {
          identity: redactIdentityIfNative(db.identity),
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "commit_replacement_workspace_atomic": {
        // R3-P1-02: 与 db.rs / webDb.ts 保持一致，强制全部工作区数据集合均为空
        if (
          db.identity !== null ||
          db.contacts.length > 0 ||
          db.messages.length > 0 ||
          db.groups.length > 0 ||
          db.partials.length > 0 ||
          db.fileTransfers.size > 0
        ) {
          throw new Error("工作区非空（存在残留身份或业务数据），拒绝原子写入替换工作区");
        }
        const expectedEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : undefined;
        if (expectedEpoch && expectedEpoch !== "__EMPTY__" && db.workspaceEpoch !== expectedEpoch) {
          throw new Error("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，替换工作区提交已中止");
        }
        const rid = typeof args.rendererId === "string" ? args.rendererId : undefined;
        const lockGen = typeof args.lockGen === "number" ? args.lockGen : undefined;
        if (rid !== undefined && lockGen !== undefined) {
          ensureRendererAndGen(rid, lockGen);
        }
        const identity = prepareIdentityForStore(args.identity as Identity, rid, lockGen);
        const settingsEntries = Array.isArray(args.settingsEntries) ? (args.settingsEntries as SettingEntry[]) : [];
        const contacts = Array.isArray(args.contacts) ? (args.contacts as ReplacementContactInput[]) : [];

        const nextContacts: Contact[] = [];
        const nextMessages: Message[] = [];
        let contactIdCursor = db.nextContactId;
        let msgIdCursor = db.nextMsgId;
        for (const c of contacts) {
          const cid = contactIdCursor++;
          nextContacts.push({
            id: cid,
            name: c.name,
            publicKey: c.publicKey,
            fingerprint: c.fingerprint,
            verified: !!c.verified,
            createdAt: c.createdAt,
          });
          for (const m of c.messages ?? []) {
            nextMessages.push({
              id: msgIdCursor++,
              contactId: cid,
              groupId: null,
              direction: m.direction,
              body: m.body,
              msgId: m.msgId,
              blocks: [...m.blocks],
              signatureOk: !!m.signatureOk,
              status: m.status,
              senderFpr: m.senderFpr,
              createdAt: m.createdAt,
            });
          }
        }

        db.identity = { ...identity };
        db.nextContactId = contactIdCursor;
        db.nextMsgId = msgIdCursor;
        db.contacts.push(...nextContacts);
        db.messages.push(...nextMessages);
        for (const s of settingsEntries) {
          db.settings.set(s.key, s.value);
        }
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, "0");
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return {
          identity: redactIdentityIfNative(db.identity),
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "failed_unlock_increment": {
        ensureEpochMatches(args.expectedEpoch, false);
        const cur = Number.parseInt(db.settings.get(FAILED_UNLOCK_COUNT_KEY) ?? "0", 10) || 0;
        const dbLimit = db.settings.has(FAILED_WIPE_LIMIT_KEY)
          ? parseFailedWipeLimit(db.settings.get(FAILED_WIPE_LIMIT_KEY))
          : Number(args.limit);
        const next = cur + 1;
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, String(next));
        return {
          count: next,
          reachedLimit: dbLimit > 0 && next >= dbLimit,
          workspaceEpoch: db.workspaceEpoch,
        };
      }
      case "failed_unlock_reset": {
        ensureEpochMatches(args.expectedEpoch, false);
        db.settings.set(FAILED_UNLOCK_COUNT_KEY, "0");
        db.workspaceEpoch = nextEpoch();
        db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        return { workspaceEpoch: db.workspaceEpoch };
      }
      case "contacts_list":
        return db.contacts.map((c) => ({ ...c }));
      case "contact_add": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const raw = args.contact as Contact;
        const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
        const normFpr =
          typeof raw.fingerprint === "string" && raw.fingerprint.replace(/\s+/g, "")
            ? raw.fingerprint.replace(/\s+/g, "").toLowerCase()
            : null;
        if (normFpr) {
          const dup = db.contacts.find(
            (x) =>
              typeof x.fingerprint === "string" &&
              x.fingerprint.replace(/\s+/g, "").toLowerCase() === normFpr,
          );
          if (dup) return { ...dup };
        }
        const c: Contact = { ...raw, fingerprint: normFpr, id: db.nextContactId++ };
        db.contacts.push(c);
        if (clockEntry) db.settings.set(clockEntry.key, clockEntry.value);
        return { ...c };
      }
      case "contact_update": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const raw = args.contact as Contact;
        const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
        const normFpr =
          typeof raw.fingerprint === "string" && raw.fingerprint.replace(/\s+/g, "")
            ? raw.fingerprint.replace(/\s+/g, "").toLowerCase()
            : null;
        if (
          normFpr &&
          db.contacts.some(
            (x) =>
              x.id !== raw.id &&
              typeof x.fingerprint === "string" &&
              x.fingerprint.replace(/\s+/g, "").toLowerCase() === normFpr,
          )
        ) {
          throw new Error("联系人指纹冲突：已存在相同指纹的其他联系人");
        }
        const c: Contact = { ...raw, fingerprint: normFpr };
        db.contacts = db.contacts.map((x) => (x.id === c.id ? { ...c } : x));
        if (clockEntry) db.settings.set(clockEntry.key, clockEntry.value);
        return { ...c };
      }
      case "contact_delete":
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.contacts = db.contacts.filter((x) => x.id !== args.id);
        db.messages = db.messages.filter((m) => m.contactId !== args.id);
        return null;
      case "contact_delete_guarded": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const id = Number(args.id);
        const maxTs = typeof args.maxMessageCreatedAt === "number" ? args.maxMessageCreatedAt : null;
        const clockEntry = (args.clockEntry as SettingEntry | null | undefined) ?? null;
        const tombstoneEntry = (args.tombstoneEntry as SettingEntry | null | undefined) ?? null;
        const exists = db.contacts.some((x) => x.id === id);
        if (!exists) {
          if (clockEntry) db.settings.set(clockEntry.key, clockEntry.value);
          if (tombstoneEntry) db.settings.set(tombstoneEntry.key, tombstoneEntry.value);
          return { deleted: false, reason: "not_found" };
        }
        if (maxTs != null) {
          let latest = -Infinity;
          for (const m of db.messages) {
            if (m.contactId === id && m.createdAt > latest) latest = m.createdAt;
          }
          if (latest > maxTs) {
            return { deleted: false, reason: "newer_message" };
          }
        }
        db.contacts = db.contacts.filter((x) => x.id !== id);
        db.messages = db.messages.filter((m) => m.contactId !== id);
        if (clockEntry) db.settings.set(clockEntry.key, clockEntry.value);
        if (tombstoneEntry) db.settings.set(tombstoneEntry.key, tombstoneEntry.value);
        return { deleted: true, reason: null };
      }
      case "messages_list": {
        const cid = args.contactId as number | null | undefined;
        return db.messages
          .filter((m) => (cid == null ? m.contactId == null && m.groupId == null : m.contactId === cid))
          .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
          .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      }
      case "messages_list_by_group":
        return db.messages
          .filter((m) => m.groupId === args.groupId)
          .map((m) => ({ ...m, channel: m.channel ?? null, endpointId: m.endpointId ?? null }))
          .sort((a, b) => a.createdAt - b.createdAt || a.id - b.id);
      case "messages_list_page":
      case "messages_list_by_group_page": {
        const hasRenderer = args.rendererId !== undefined && args.rendererId !== null;
        const hasLockGen = args.lockGen !== undefined && args.lockGen !== null;
        if (hasRenderer !== hasLockGen) {
          throw new Error("会话守卫参数不完整");
        }
        if (hasRenderer && hasLockGen) {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        const expEpoch = typeof args.expectedEpoch === "string" ? args.expectedEpoch : "";
        if (expEpoch && expEpoch !== db.workspaceEpoch) {
          throw new Error("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次读取已中止");
        }
        const rawLimit = args.limit;
        let pageLimit = 200;
        if (rawLimit !== undefined && rawLimit !== null) {
          const n = Number(rawLimit);
          if (!Number.isFinite(n) || n < 0) throw new Error("无效的分页大小");
          pageLimit = Math.min(1000, Math.max(1, Math.floor(n)));
        }
        const parsePageId = (raw: unknown, label: string): number | null => {
          if (raw === undefined || raw === null) return null;
          if (typeof raw !== "number" || !Number.isSafeInteger(raw)) throw new Error(`无效的分页游标 ${label}`);
          return raw;
        };
        const afterId = parsePageId(args.afterId, "afterId");
        const requestedMaxId = parsePageId(args.maxId, "maxId");
        const effectiveMaxId =
          requestedMaxId ??
          (db.messages.length === 0 ? 0 : Math.max(...db.messages.map((m) => m.id)));
        const isGroup = cmd === "messages_list_by_group_page";
        const cid = isGroup ? null : args.contactId == null ? null : Number(args.contactId);
        const gid = isGroup ? String(args.groupId ?? "") : null;
        if (
          (!isGroup && cid !== null && Number.isNaN(cid)) ||
          effectiveMaxId < 0 ||
          (afterId !== null && afterId >= effectiveMaxId)
        ) {
          return {
            items: [],
            nextAfterId: null,
            hasMore: false,
            maxId: effectiveMaxId,
            workspaceEpoch: db.workspaceEpoch,
          };
        }
        const matched = db.messages
          .filter((m) => {
            if (isGroup) return m.groupId === gid;
            return cid === null ? m.contactId == null && m.groupId == null : m.contactId === cid;
          })
          .filter((m) => (afterId === null || m.id > afterId) && m.id <= effectiveMaxId)
          .sort((a, b) => a.id - b.id);
        const hasMore = matched.length > pageLimit;
        const items = (hasMore ? matched.slice(0, pageLimit) : matched).map((m) => ({
          ...m,
          channel: m.channel ?? null,
          endpointId: m.endpointId ?? null,
        }));
        const nextAfterId = hasMore && items.length > 0 ? items[items.length - 1].id : null;
        return { items, nextAfterId, hasMore, maxId: effectiveMaxId, workspaceEpoch: db.workspaceEpoch };
      }
      case "message_add":
      case "message_add_if_absent": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const raw = args.message as Message;
        if (args.requireOwnerExists === true) {
          if (raw.contactId != null && !db.contacts.some((c) => c.id === raw.contactId)) {
            throw new Error("目标联系人已不存在，已拒绝写入孤儿消息");
          }
          if (raw.groupId != null && !db.groups.some((g) => g.id === raw.groupId)) {
            throw new Error("目标群组已不存在，已拒绝写入孤儿消息");
          }
        }
        const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
        const addContract = validateMessageAddContract({
          direction: raw.direction,
          channel: raw.channel,
          status: raw.status,
          endpointId: raw.endpointId,
        });
        if (!addContract.ok) {
          throw new Error(addContract.message);
        }
        const normChannel = addContract.channel;
        const normEndpointId = addContract.endpointId;
        if (trimmedMsgId) {
          const existing = db.messages.find((x) => {
            if ((x.msgId ?? "").trim() !== trimmedMsgId) return false;
            if ((x.contactId ?? null) !== (raw.contactId ?? null)) return false;
            if ((x.groupId ?? null) !== (raw.groupId ?? null)) return false;
            if (x.direction !== raw.direction) return false;
            if (raw.groupId != null && raw.direction === "in") {
              return (x.senderFpr ?? "").toLowerCase() === (raw.senderFpr ?? "").toLowerCase();
            }
            return true;
          });
          if (existing) {
            const outMsg = { ...existing, channel: existing.channel ?? null, endpointId: existing.endpointId ?? null };
            return cmd === "message_add_if_absent" ? { message: outMsg, inserted: false } : outMsg;
          }
        }
        const m: Message = {
          ...raw,
          msgId: trimmedMsgId,
          channel: normChannel,
          endpointId: normEndpointId,
          id: db.nextMsgId++,
        };
        db.messages.push(m);
        const outMsg = { ...m };
        return cmd === "message_add_if_absent" ? { message: outMsg, inserted: true } : outMsg;
      }
      case "message_replace": {
        const hasNativeBinding =
          pgpActiveRendererId !== null || args.rendererId !== undefined || args.lockGen !== undefined;
        if (hasNativeBinding) {
          if (typeof args.rendererId !== "string" || !args.rendererId.trim() || typeof args.lockGen !== "number") {
            throw new Error("缺少完整的原生会话守卫参数（rendererId/lockGen），已拒绝破坏性替换");
          }
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        // R6-10: 非原生绑定或显式传令牌时无条件要求有效写会话令牌（不再因无活跃会话跳过校验）
        if (!hasNativeBinding || args.expectedSessionToken !== undefined) {
          assertRequiredWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        }
        ensureEpochMatches(args.expectedEpoch, false);
        const oldId = Number(args.oldId);
        const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
        const expectedSenderFpr =
          typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
        const allowedCheck = validateAllowedOldStatuses(args.allowedStatuses);
        if (!allowedCheck.ok) {
          throw new Error("无效的替换允许状态");
        }
        const allowedStatuses = allowedCheck.statuses;
        const raw = args.replacement as Message;
        if (raw.direction !== "out") {
          throw new Error("仅允许替换本机出站消息");
        }
        if (raw.status !== "sending" && raw.status !== "local") {
          throw new Error("替换目标状态仅允许 sending 或 local");
        }
        if (!expectedMsgId) {
          throw new Error("缺少原消息 msgId 校验条件");
        }
        if (!expectedSenderFpr) {
          throw new Error("缺少原消息发件人校验条件");
        }
        const trimmedMsgId = typeof raw.msgId === "string" ? raw.msgId.trim() : "";
        if (!trimmedMsgId) {
          throw new Error("替换消息缺少有效的 msgId");
        }
        if (trimmedMsgId === expectedMsgId) {
          throw new Error("替换消息不得复用原 msgId");
        }
        const normNewSender = typeof raw.senderFpr === "string" ? raw.senderFpr.trim().toLowerCase() : "";
        if (!normNewSender) {
          throw new Error("替换消息缺少发件人指纹");
        }
        const chCheck = normalizeMessageChannelStrict(raw.channel);
        if (!chCheck.ok) {
          return { replaced: false, message: null, reason: chCheck.reason };
        }
        const normNewChannel = chCheck.channel;
        const newEpCheck = normalizeMessageEndpointIdStrict(raw.endpointId);
        if (!newEpCheck.ok) {
          throw new Error(`无效的 endpointId 类型: ${typeof raw.endpointId}`);
        }
        const normNewEndpointId = newEpCheck.endpointId;
        if (normNewChannel !== "room" && normNewEndpointId !== null) {
          throw new Error("非独立房间消息不得携带 endpointId");
        }
        const pairCheck = validateReplacementChannelStatusPair(normNewChannel, raw.status);
        if (!pairCheck.ok) {
          return { replaced: false, message: null, reason: pairCheck.reason };
        }
        const idx = db.messages.findIndex((x) => x.id === oldId);
        if (idx < 0) return { replaced: false, message: null, reason: "not_found" };
        const existing = db.messages[idx];
        if (
          existing.direction !== "out" ||
          (existing.contactId ?? null) !== (raw.contactId ?? null) ||
          (existing.groupId ?? null) !== (raw.groupId ?? null)
        ) {
          return { replaced: false, message: null, reason: "conv_mismatch" };
        }
        if ((existing.msgId ?? "").trim() !== expectedMsgId) {
          return { replaced: false, message: null, reason: "msg_id_mismatch" };
        }
        if ((existing.msgId ?? "").trim() === trimmedMsgId) {
          return { replaced: false, message: null, reason: "same_msg_id" };
        }
        const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
        if (!existingSender) {
          return { replaced: false, message: null, reason: "old_sender_missing" };
        }
        if (existingSender !== expectedSenderFpr) {
          return { replaced: false, message: null, reason: "sender_mismatch" };
        }
        if (normNewSender !== existingSender) {
          return { replaced: false, message: null, reason: "replacement_sender_mismatch" };
        }
        if (!allowedStatuses.includes(existing.status)) {
          return { replaced: false, message: null, reason: "status_mismatch" };
        }
        const existingChannel =
          typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
        const existingEndpointId = normalizeMessageEndpointId(existing.endpointId);
        if (existingChannel !== null && normNewChannel !== existingChannel) {
          return { replaced: false, message: null, reason: "channel_mismatch" };
        }
        if (existingEndpointId !== null) {
          if (normNewChannel !== "room") {
            return { replaced: false, message: null, reason: "channel_mismatch" };
          }
          if (normNewEndpointId !== existingEndpointId) {
            return { replaced: false, message: null, reason: "endpoint_mismatch" };
          }
        }
        if (raw.contactId == null && raw.groupId == null) {
          return { replaced: false, message: null, reason: "owner_missing" };
        }
        if (raw.contactId != null && !db.contacts.some((c) => c.id === raw.contactId)) {
          return { replaced: false, message: null, reason: "owner_missing" };
        }
        if (raw.groupId != null && !db.groups.some((g) => g.id === raw.groupId)) {
          return { replaced: false, message: null, reason: "owner_missing" };
        }
        const dup = db.messages.find(
          (x) =>
            x.id !== oldId &&
            (x.msgId ?? "").trim() === trimmedMsgId &&
            (x.contactId ?? null) === (raw.contactId ?? null) &&
            (x.groupId ?? null) === (raw.groupId ?? null) &&
            x.direction === raw.direction,
        );
        if (dup) return { replaced: false, message: null, reason: "duplicate_msg_id" };
        // R6-7: 事务快照与确定性回滚映射（[REPLACE_ROLLED_BACK]）
        const snapshot = db.messages.slice();
        const savedNextId = db.nextMsgId;
        try {
          db.messages.splice(idx, 1);
          if (db.failNextReplaceRollback) {
            const reason = db.failNextReplaceRollback;
            db.failNextReplaceRollback = null;
            throw new Error(reason);
          }
          const saved: Message = {
            ...raw,
            msgId: trimmedMsgId,
            channel: normNewChannel,
            endpointId: normNewEndpointId,
            id: db.nextMsgId++,
          };
          db.messages.push(saved);
          return { replaced: true, message: { ...saved }, reason: null };
        } catch (err) {
          db.messages = snapshot;
          db.nextMsgId = savedNextId;
          const msg = err instanceof Error ? err.message : String(err);
          throw new Error(`${REPLACE_ROLLED_BACK_PREFIX} ${msg}`);
        }
      }
      case "message_delete":
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.messages = db.messages.filter((m) => m.id !== args.id);
        return null;
      case "message_delete_conditional": {
        const hasNativeBinding =
          pgpActiveRendererId !== null || args.rendererId !== undefined || args.lockGen !== undefined;
        if (hasNativeBinding) {
          if (typeof args.rendererId !== "string" || !args.rendererId.trim() || typeof args.lockGen !== "number") {
            throw new Error("缺少完整的原生会话守卫参数（rendererId/lockGen），已拒绝条件删除");
          }
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        if (!hasNativeBinding || args.expectedSessionToken !== undefined) {
          assertRequiredWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        }
        ensureEpochMatches(args.expectedEpoch, false);
        const id = Number(args.id);
        const expectedMsgId = typeof args.expectedMsgId === "string" ? args.expectedMsgId.trim() : "";
        const expectedSenderFpr =
          typeof args.expectedSenderFpr === "string" ? args.expectedSenderFpr.trim().toLowerCase() : "";
        const allowedDelCheck = validateAllowedOldStatuses(args.allowedStatuses);
        if (!expectedMsgId) throw new Error("缺少原消息 msgId 校验条件");
        if (!expectedSenderFpr) throw new Error("缺少原消息发件人校验条件");
        if (!allowedDelCheck.ok) {
          throw new Error("无效的条件删除允许状态");
        }
        const allowedStatuses = allowedDelCheck.statuses;
        const expectedContactId =
          args.expectedContactId === null || args.expectedContactId === undefined ? null : Number(args.expectedContactId);
        const expectedGroupId =
          typeof args.expectedGroupId === "string" && args.expectedGroupId.trim() ? args.expectedGroupId : null;
        const expectedChCheck = normalizeMessageChannelStrict(args.expectedChannel);
        if (!expectedChCheck.ok) {
          return { deleted: false, reason: expectedChCheck.reason };
        }
        const expectedChannel = expectedChCheck.channel;
        const expectedEpCheck = normalizeMessageEndpointIdStrict(args.expectedEndpointId);
        if (!expectedEpCheck.ok) {
          throw new Error(`无效的 expectedEndpointId 类型: ${typeof args.expectedEndpointId}`);
        }
        const expectedEndpointId = expectedEpCheck.endpointId;
        const idx = db.messages.findIndex((m) => m.id === id);
        if (idx < 0) return { deleted: false, reason: "not_found" };
        const existing = db.messages[idx];
        if (
          existing.direction !== "out" ||
          (existing.contactId ?? null) !== expectedContactId ||
          (existing.groupId ?? null) !== expectedGroupId
        ) {
          return { deleted: false, reason: "conv_mismatch" };
        }
        if ((existing.msgId ?? "").trim() !== expectedMsgId) {
          return { deleted: false, reason: "msg_id_mismatch" };
        }
        const existingSender = (existing.senderFpr ?? "").trim().toLowerCase();
        if (!existingSender) return { deleted: false, reason: "old_sender_missing" };
        if (existingSender !== expectedSenderFpr) return { deleted: false, reason: "sender_mismatch" };
        if (!allowedStatuses.includes(existing.status)) return { deleted: false, reason: "status_mismatch" };
        const existingChannel =
          typeof existing.channel === "string" && existing.channel.trim() ? existing.channel.trim() : null;
        const existingEndpointId = normalizeMessageEndpointId(existing.endpointId);
        if (existingChannel !== expectedChannel) return { deleted: false, reason: "channel_mismatch" };
        if (existingEndpointId !== expectedEndpointId) return { deleted: false, reason: "endpoint_mismatch" };
        db.messages.splice(idx, 1);
        return { deleted: true, reason: null };
      }
      case "message_set_status": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        if (!isValidMessageStatus(args.status)) {
          throw new Error(`无效的消息状态: ${String(args.status)}`);
        }
        const m = db.messages.find((x) => x.id === args.id);
        const nextStatus = args.status;
        if (!m) {
          return { updated: false, currentStatus: null, reason: "not_found" };
        }
        if (m.direction === "out" && isOutgoingStatusDowngrade(m.status, nextStatus)) {
          return { updated: false, currentStatus: m.status, reason: "monotonic_rejected" };
        }
        m.status = nextStatus;
        return { updated: true, currentStatus: nextStatus, reason: null };
      }
      case "message_update_body": {
        ensureEpochMatches(args.expectedEpoch, false);
        const m = db.messages.find((x) => x.id === args.id);
        if (m) m.body = String(args.body ?? "");
        return null;
      }
      case "message_exists_by_msg_id":
        return db.messages.some((m) => m.msgId === args.msgId &&
          (args.senderFpr == null || m.senderFpr == null || m.senderFpr.toLowerCase() === String(args.senderFpr).toLowerCase()) &&
          (args.groupId == null || m.groupId == null || m.groupId === args.groupId));
      case "groups_list":
        return db.groups.map((g) => ({ ...g, membershipUnverified: Boolean(g.membershipUnverified) }));
      case "group_upsert": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const g: Group = { ...(args.group as Group), membershipUnverified: Boolean((args.group as Group)?.membershipUnverified) };
        const renameOnlyIfExists = args.renameOnlyIfExists === true;
        const expectedCurrentName = typeof args.expectedCurrentName === "string" ? args.expectedCurrentName : undefined;
        const existingIdx = db.groups.findIndex((x) => x.id === g.id);
        if (expectedCurrentName !== undefined) {
          if (existingIdx < 0) return { ...g };
          if (db.groups[existingIdx].name === expectedCurrentName) {
            db.groups[existingIdx] = { ...db.groups[existingIdx], name: g.name };
          }
          return { ...db.groups[existingIdx] };
        }
        if (renameOnlyIfExists && existingIdx >= 0) {
          db.groups[existingIdx] = { ...db.groups[existingIdx], name: g.name };
          return { ...db.groups[existingIdx] };
        }
        db.groups = [...db.groups.filter((x) => x.id !== g.id), { ...g }];
        return { ...g };
      }
      case "group_delete": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const id = String(args.id ?? "");
        const hasOnlyIfEmpty =
          args.onlyIfEmptyCreatedAt !== undefined ||
          args.onlyIfEmptyCreator !== undefined ||
          args.onlyIfEmptyMaxMembers !== undefined;
        if (hasOnlyIfEmpty) {
          const expCreatedAt = typeof args.onlyIfEmptyCreatedAt === "number" ? args.onlyIfEmptyCreatedAt : null;
          const expCreator = typeof args.onlyIfEmptyCreator === "string" ? args.onlyIfEmptyCreator.trim().toLowerCase() : null;
          const expMaxMembers = typeof args.onlyIfEmptyMaxMembers === "number" ? args.onlyIfEmptyMaxMembers : null;
          if (expCreatedAt === null || !expCreator || expMaxMembers === null) {
            return null;
          }
          const existing = db.groups.find((x) => x.id === id);
          if (!existing) return null;
          const members = Array.isArray(existing.members) ? existing.members : [];
          const creatorMatches = (existing.creator ?? "").trim().toLowerCase() === expCreator;
          const membersMatch =
            members.length <= expMaxMembers &&
            members.every((m) => (m ?? "").trim().toLowerCase() === expCreator);
          if (existing.createdAt !== expCreatedAt || !creatorMatches || !membersMatch) {
            return null;
          }
          if (db.messages.some((m) => m.groupId === id)) {
            return null;
          }
          const tombstoneEntry = (args.tombstoneEntry as { key: string; value: string } | null | undefined) ?? null;
          if (tombstoneEntry && typeof tombstoneEntry.key === "string" && tombstoneEntry.key) {
            db.settings.set(tombstoneEntry.key, tombstoneEntry.value);
          }
          db.groups = db.groups.filter((x) => x.id !== id);
          return null;
        }
        const tombstoneEntry = (args.tombstoneEntry as { key: string; value: string } | null | undefined) ?? null;
        if (tombstoneEntry && typeof tombstoneEntry.key === "string" && tombstoneEntry.key) {
          db.settings.set(tombstoneEntry.key, tombstoneEntry.value);
        }
        db.groups = db.groups.filter((x) => x.id !== id);
        db.messages = db.messages.filter((m) => m.groupId !== id);
        return null;
      }
      case "partial_list":
        return db.partials.map((p) => ({ ...p }));
      case "partial_upsert": {
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const p = args.partial as PartialMessage;
        db.partials = [...db.partials.filter((x) => x.msgId !== p.msgId), { ...p }];
        return null;
      }
      case "partial_delete":
        if (typeof args.rendererId === "string" && typeof args.lockGen === "number") {
          ensureRendererAndGen(args.rendererId, args.lockGen);
        }
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.partials = db.partials.filter((x) => x.msgId !== args.msgId);
        return null;
      case "file_transfer_list":
        return [...db.fileTransfers.values()].map((t) => ({ ...t }));
      case "file_transfer_upsert": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const t = args.transfer as PersistedFileTransfer;
        db.fileTransfers.set(t.storageId, { ...t });
        return null;
      }
      case "file_transfer_delete":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.fileTransfers.delete(String(args.storageId));
        return null;
      case "settings_get":
        return db.settings.get(String(args.key)) ?? null;
      case "settings_set":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.settings.set(String(args.key), String(args.value));
        return null;
      case "settings_batch_set_guarded": {
        ensureEpochMatches(args.expectedEpoch, true);
        const entries = (args.entries as SettingEntry[]) ?? [];
        for (const e of entries) {
          db.settings.set(e.key, e.value);
        }
        if (args.advanceEpoch !== false) {
          db.workspaceEpoch = nextEpoch();
          db.settings.set("workspace_epoch_v1", db.workspaceEpoch);
        }
        return { workspaceEpoch: db.workspaceEpoch };
      }
      case "wipe_all":
      case "secure_shred_all": {
        ensureEpochMatches(args.expectedEpoch, false);
        // A03: 先撤销全部原生 PGP 会话，再执行数据清理并返回权威 { floor, sessionRev }
        const locked = lockAllPgpNow();
        reset();
        return locked;
      }
      case "export_identity_private_key_to_path": {
        const activeFp = ensureActiveSessionFingerprint(args.rendererId, args.lockGen, args.sessionRev);
        if (!db.identity) throw new Error("本机不存在可导出的身份私钥");
        if (db.identity.fingerprint.toLowerCase().replace(/\s+/g, "") !== activeFp) {
          throw new Error("活动解锁会话指纹与本机存储身份不一致，已中止私钥导出");
        }
        const destPath = String(args.destPath ?? "").trim();
        if (!destPath) throw new Error("导出私钥目标路径为空");
        const isContent = destPath.startsWith("content://");
        const isAbs = destPath.startsWith("/") || /^[A-Za-z]:[\\/]/.test(destPath) || destPath.startsWith("file:///");
        if (!isContent && !isAbs) {
          throw new Error("导出私钥目标必须是绝对路径");
        }
        if (destPath.includes(".vault_seal.key") || destPath.includes("/.pigeon_app_dir/")) {
          throw new Error("禁止将私钥导出到应用数据目录内部");
        }
        db.exportedPrivateKeyFiles.set(destPath, db.identity.privateKey);
        return null;
      }
      case "attachment_put_chunk":
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        db.attChunks.set(`${args.fileId}:${args.index}`, b64ToU8(String(args.dataB64 ?? "")));
        return null;
      case "attachment_assemble": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        const total = Number(args.totalChunks);
        const parts: Uint8Array[] = [];
        let sum = 0;
        let missing = false;
        for (let i = 0; i < total; i++) {
          const p = db.attChunks.get(`${fid}:${i}`);
          if (!p) {
            missing = true;
            break;
          }
          parts.push(p);
          sum += p.byteLength;
        }
        if (missing) {
          const existing = db.attFiles.get(fid);
          if (existing && (db.attUnverified.has(fid) || db.attVerified.has(fid))) {
            db.attVerified.delete(fid);
            db.attMeta.delete(fid);
            db.attUnverified.add(fid);
            return existing.byteLength;
          }
          throw new Error("缺少附件分片");
        }
        const merged = new Uint8Array(sum);
        let off = 0;
        for (let i = 0; i < total; i++) {
          merged.set(parts[i], off);
          off += parts[i].byteLength;
          db.attChunks.delete(`${fid}:${i}`);
        }
        db.attFiles.set(fid, merged);
        db.attVerified.delete(fid);
        db.attMeta.delete(fid);
        db.attUnverified.add(fid);
        return sum;
      }
      case "attachment_mark_verified": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        if (db.attFiles.has(fid)) {
          db.attUnverified.delete(fid);
          db.attVerified.add(fid);
          if (args.meta && typeof args.meta === "object") {
            db.attMeta.set(fid, { ...(args.meta as AttachmentVerifiedMeta) });
          }
        }
        return null;
      }
      case "attachment_cleanup_unverified": {
        ensureEpochMatches(args.expectedEpoch, false);
        const keep = new Set<string>(
          Array.isArray(args.keepStorageIds) ? (args.keepStorageIds as string[]) : [],
        );
        let removed = 0;
        // NEW-P0-01: 仅清理显式标记为未校验的组装临时文件，绝不删除既无 verified 也无 unverified 的旧版 v26.12.15 存量附件
        for (const fid of [...db.attFiles.keys()]) {
          if (db.attUnverified.has(fid) && !db.attVerified.has(fid) && !keep.has(fid)) {
            db.attFiles.delete(fid);
            db.attUnverified.delete(fid);
            db.attMeta.delete(fid);
            removed += 1;
          }
        }
        for (const key of [...db.attChunks.keys()]) {
          const fid = key.split(":")[0];
          if (!keep.has(fid)) {
            db.attChunks.delete(key);
            removed += 1;
          }
        }
        return removed;
      }
      case "attachment_info": {
        const fid = String(args.fileId);
        const buf = db.attFiles.get(fid);
        if (!buf) {
          return { exists: false, size: 0, verified: false, legacy: false, format: null, plainSize: null, sha256: null, totalChunks: null };
        }
        const isVerified = db.attVerified.has(fid);
        const isUnverified = db.attUnverified.has(fid);
        const isLegacy = !isVerified && !isUnverified;
        const meta = db.attMeta.get(fid);
        return {
          exists: true,
          size: buf.byteLength,
          verified: isVerified || isLegacy,
          legacy: isLegacy,
          format: meta?.format ?? (isLegacy ? "plain" : null),
          plainSize: meta?.plainSize ?? (isLegacy ? buf.byteLength : null),
          sha256: meta?.sha256 ?? null,
          totalChunks: meta?.totalChunks ?? null,
        };
      }
      case "attachment_read_chunk": {
        const buf = db.attFiles.get(String(args.fileId));
        if (!buf) throw new Error("not found");
        const off = Number(args.offset ?? 0);
        const len = Number(args.length ?? 262144);
        const slice = buf.subarray(off, Math.min(buf.byteLength, off + len));
        return { dataB64: u8ToB64(slice), totalSize: buf.byteLength, eof: off + slice.byteLength >= buf.byteLength };
      }
      case "attachment_delete": {
        assertActiveWriteSession(typeof args.expectedSessionToken === "number" ? args.expectedSessionToken : undefined);
        ensureEpochMatches(args.expectedEpoch, false);
        const fid = String(args.fileId);
        db.attFiles.delete(fid);
        db.attVerified.delete(fid);
        db.attUnverified.delete(fid);
        db.attMeta.delete(fid);
        for (const key of [...db.attChunks.keys()]) {
          if (key.startsWith(`${fid}:`)) db.attChunks.delete(key);
        }
        return null;
      }
      case "core_create_wipe_verifier": {
        const passphrase = String(args.passphrase ?? "");
        if (passphrase.length < 6) throw new Error("备用保护口令至少需要 6 位字符");
        if (typeof args.iters === "number") {
          const iters = args.iters;
          if (!Number.isInteger(iters) || iters < MIN_WIPE_PBKDF2_ITERS || iters > MAX_WIPE_PBKDF2_ITERS) {
            throw new Error("KDF 迭代次数超出安全边界");
          }
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const hash = await mockPbkdf2Sha256(passphrase, salt, iters);
          return JSON.stringify({
            v: 1,
            alg: "PBKDF2-SHA256",
            iters,
            saltB64: u8ToB64(salt),
            hashB64: u8ToB64(hash),
          });
        }
        return createWipeVerifierArgon2id(passphrase);
      }
      case "core_verify_wipe_passphrase": {
        const passphrase = String(args.passphrase ?? "");
        const storedRaw = typeof args.storedRaw === "string" ? args.storedRaw : null;
        const inspected = inspectWipeVerifier(storedRaw);
        if (inspected.state === "absent") return { status: "absent" };
        if (inspected.state === "corrupted") return { status: "corrupted", reason: inspected.reason };
        if (!passphrase) return { status: "mismatch" };
        const actual =
          inspected.record.v === 2
            ? deriveArgon2idBytes(passphrase, inspected.salt, inspected.record.mKiB, inspected.record.t, inspected.record.p)
            : await mockPbkdf2Sha256(passphrase, inspected.salt, inspected.record.iters);
        return mockConstTimeEq(actual, inspected.expectedHash) ? { status: "match" } : { status: "mismatch" };
      }
      case "core_create_primary_passphrase_verifier": {
        const passphrase = String(args.passphrase ?? "");
        if (!passphrase) return "";
        if (typeof args.iters === "number") {
          const iters = args.iters;
          if (!Number.isInteger(iters) || iters < MIN_WIPE_PBKDF2_ITERS || iters > MAX_WIPE_PBKDF2_ITERS) {
            throw new Error("KDF 迭代次数超出安全边界");
          }
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const hash = await mockPbkdf2Sha256(`pigeon-primary-pass-v1:${passphrase}`, salt, iters);
          return JSON.stringify({
            v: 1,
            alg: "PBKDF2-SHA256",
            iters,
            saltB64: u8ToB64(salt),
            hashB64: u8ToB64(hash),
          });
        }
        return createPrimaryPassphraseVerifierArgon2id(passphrase);
      }
      case "core_verify_primary_passphrase": {
        const passphrase = String(args.passphrase ?? "");
        const storedRaw = typeof args.storedRaw === "string" ? args.storedRaw : null;
        const inspected = inspectWipeVerifier(storedRaw);
        if (inspected.state === "absent") return { status: "absent" };
        if (inspected.state === "corrupted") return { status: "corrupted", reason: inspected.reason };
        if (!passphrase) return { status: "mismatch" };
        const actual =
          inspected.record.v === 2
            ? deriveArgon2idBytes(
                `pigeon-primary-pass-v1:${passphrase}`,
                inspected.salt,
                inspected.record.mKiB,
                inspected.record.t,
                inspected.record.p,
              )
            : await mockPbkdf2Sha256(`pigeon-primary-pass-v1:${passphrase}`, inspected.salt, inspected.record.iters);
        return mockConstTimeEq(actual, inspected.expectedHash) ? { status: "match" } : { status: "mismatch" };
      }
      case "core_pgp_init_session": {
        const nextFloor = Math.max(pgpMinValidGen, pgpMaxSeenGen) + 1;
        pgpMinValidGen = nextFloor;
        pgpMaxSeenGen = nextFloor;
        pgpSessionRev += 1;
        pgpActive = null;
        pgpStaged.clear();
        pgpPendingKeys.clear();
        pgpCancelledStageRequests.clear();
        pqSessionRev += 1;
        clearAllPqState();
        pgpActiveRendererId = `pgp_mock_r_${++pgpRendererSeq}`;
        return {
          rendererId: pgpActiveRendererId,
          floor: pgpMinValidGen,
          sessionRev: pgpSessionRev,
          pqSessionRev,
        };
      }
      case "core_pgp_generate_identity": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPendingIssuance(rid, lockGen);
        try {
          const curve = args.curve === "p256" ? "p256" : "curve25519";
          const params =
            curve === "p256"
              ? { type: "ecc" as const, curve: "nistP256" as const }
              : { type: "curve25519" as const };
          const passphrase = typeof args.passphrase === "string" && args.passphrase.length > 0 ? args.passphrase : undefined;
          const { privateKey, publicKey } = await openpgp.generateKey({
            ...params,
            userIDs: [{ name: String(args.name ?? ""), email: String(args.email ?? "") }],
            passphrase,
            format: "armored",
          });
          const key = await openpgp.readKey({ armoredKey: publicKey });
          const privateKeyHandle = finishPendingIssuance(resv, privateKey)!;
          return { publicKey, privateKey: privateKeyHandle, fingerprint: key.getFingerprint().toLowerCase() };
        } catch (err) {
          finishPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pgp_inspect_public_key": {
        const armored = String(args.armored ?? "").trim();
        if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(armored)) {
          throw new Error("检测到私钥块，请仅提供公钥");
        }
        const key = await openpgp.readKey({ armoredKey: armored });
        if (key.isPrivate()) throw new Error("检测到私钥，请仅提供公钥");
        const uid = parseMockUserId(key.users.find((u) => u.userID)?.userID);
        return {
          fingerprint: key.getFingerprint().toLowerCase(),
          name: uid.name,
          email: uid.email,
          keyId: mockKeyIdHex(key.getKeyID()) ?? "",
        };
      }
      case "core_pgp_binary_public_key_to_armored": {
        const bytes = strictB64ToU8(String(args.dataB64 ?? ""));
        const key = await openpgp.readKey({ binaryKey: bytes });
        if (key.isPrivate()) throw new Error("检测到二进制私钥文件，请仅提供公钥");
        return key.armor();
      }
      case "core_pgp_binary_private_key_to_armored": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPendingIssuance(rid, lockGen);
        try {
          const bytes = strictB64ToU8(String(args.dataB64 ?? ""));
          const key = await openpgp.readPrivateKey({ binaryKey: bytes });
          return finishPendingIssuance(resv, key.armor())!;
        } catch (err) {
          finishPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pgp_discard_pending_key": {
        const rid = ensureRenderer(args.rendererId);
        const token = String(args.keyHandle ?? "");
        const existing = pgpPendingKeys.get(token);
        if (existing && existing.rendererId === rid) {
          pgpPendingKeys.delete(token);
        }
        return null;
      }
      case "core_pgp_import_identity": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPendingIssuance(rid, lockGen);
        try {
          const armoredPrivateKey = resolveKeyRefForAuth(rid, lockGen, String(args.armoredPrivateKey ?? ""));
          const passphrase = String(args.passphrase ?? "");
          if (/BEGIN PGP PUBLIC KEY BLOCK/i.test(armoredPrivateKey)) {
            finishPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: "检测到公钥块，请提供私钥" };
          }
          let key: openpgp.PrivateKey;
          try {
            key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
          } catch (err) {
            finishPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥损坏" };
          }
          const hasPassphrase = !key.isDecrypted();
          if (hasPassphrase) {
            if (!passphrase) {
              finishPendingIssuance(resv, null);
              ensureRendererAndGen(rid, lockGen);
              return { status: "passphrase_mismatch", reason: "该私钥受口令保护，请输入口令" };
            }
            try {
              await openpgp.decryptKey({ privateKey: key, passphrase });
            } catch (err) {
              finishPendingIssuance(resv, null);
              ensureRendererAndGen(rid, lockGen);
              if (isMockWrongPassphraseError(err)) {
                return { status: "passphrase_mismatch", reason: "口令错误，无法解锁私钥" };
              }
              return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥解密失败" };
            }
          }
          const uid = parseMockUserId(key.users.find((u) => u.userID)?.userID);
          const handleToken = finishPendingIssuance(resv, armoredPrivateKey)!;
          return {
            status: "ok",
            value: {
              publicKey: key.toPublic().armor(),
              privateKey: handleToken,
              fingerprint: key.getFingerprint().toLowerCase(),
              name: uid.name,
              email: uid.email,
              hasPassphrase,
            },
          };
        } catch (err) {
          finishPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pgp_verify_passphrase": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const armoredPrivateKey = resolveKeyRefForAuth(rid, lockGen, String(args.armoredPrivateKey ?? ""));
        const passphrase = String(args.passphrase ?? "");
        if (/BEGIN PGP PUBLIC KEY BLOCK/i.test(armoredPrivateKey)) {
          ensureRendererAndGen(rid, lockGen);
          return { status: "corrupted", reason: "检测到公钥块，请提供私钥" };
        }
        let key: openpgp.PrivateKey;
        try {
          key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
        } catch (err) {
          ensureRendererAndGen(rid, lockGen);
          return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥损坏" };
        }
        if (!key.isDecrypted()) {
          if (!passphrase) {
            ensureRendererAndGen(rid, lockGen);
            return { status: "passphrase_mismatch", reason: "口令错误" };
          }
          try {
            await openpgp.decryptKey({ privateKey: key, passphrase });
          } catch (err) {
            ensureRendererAndGen(rid, lockGen);
            if (isMockWrongPassphraseError(err)) {
              return { status: "passphrase_mismatch", reason: "口令错误" };
            }
            return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥解密失败" };
          }
        }
        ensureRendererAndGen(rid, lockGen);
        return { status: "ok", value: null };
      }
      case "core_pgp_change_passphrase": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPendingIssuance(rid, lockGen);
        try {
          const armoredPrivateKey = resolveKeyRefForAuth(rid, lockGen, String(args.armoredPrivateKey ?? ""));
          const oldPass = String(args.oldPass ?? "");
          const newPass = String(args.newPass ?? "");
          if (/BEGIN PGP PUBLIC KEY BLOCK/i.test(armoredPrivateKey)) {
            finishPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: "检测到公钥块，请提供私钥" };
          }
          let key: openpgp.PrivateKey;
          try {
            key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
          } catch (err) {
            finishPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥损坏" };
          }
          let decrypted = key;
          if (!key.isDecrypted()) {
            if (!oldPass) {
              finishPendingIssuance(resv, null);
              ensureRendererAndGen(rid, lockGen);
              return { status: "passphrase_mismatch", reason: "原口令错误" };
            }
            try {
              decrypted = await openpgp.decryptKey({ privateKey: key, passphrase: oldPass });
            } catch (err) {
              finishPendingIssuance(resv, null);
              ensureRendererAndGen(rid, lockGen);
              if (isMockWrongPassphraseError(err)) {
                return { status: "passphrase_mismatch", reason: "原口令错误" };
              }
              return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥解密失败" };
            }
          }
          const reEnc = newPass ? await openpgp.encryptKey({ privateKey: decrypted, passphrase: newPass }) : decrypted;
          return { status: "ok", value: finishPendingIssuance(resv, reEnc.armor())! };
        } catch (err) {
          finishPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pgp_export_protected_private_key": {
        const activeFp = ensureActiveSessionFingerprint(args.rendererId, args.lockGen, args.sessionRev);
        const rid = String(args.rendererId);
        const lockGen = Number(args.lockGen);
        const sessionRev = Number(args.sessionRev);
        const rawRef = String(args.armoredPrivateKey ?? "");
        if (rawRef === STORED_KEY_SENTINEL && db.identity) {
          if (db.identity.fingerprint.toLowerCase().replace(/\s+/g, "") !== activeFp) {
            throw new Error("活动解锁会话指纹与本机存储身份不一致，拒绝导出受保护备份私钥");
          }
        }
        const armoredPrivateKey = resolveKeyRefForAuth(rid, lockGen, rawRef);
        const oldPass = String(args.oldPass ?? "");
        const backupPass = String(args.backupPass ?? "");
        if (!backupPass || backupPass.length < 6) {
          return { status: "corrupted", reason: "完整备份导出私钥必须使用至少 6 位非空加密口令" };
        }
        let key: openpgp.PrivateKey;
        try {
          key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
        } catch (err) {
          return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥损坏" };
        }
        let decrypted = key;
        if (!key.isDecrypted()) {
          if (!oldPass) return { status: "passphrase_mismatch", reason: "原口令错误" };
          try {
            decrypted = await openpgp.decryptKey({ privateKey: key, passphrase: oldPass });
          } catch (err) {
            if (isMockWrongPassphraseError(err)) {
              return { status: "passphrase_mismatch", reason: "原口令错误" };
            }
            return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥解密失败" };
          }
        }
        const reEnc = await openpgp.encryptKey({ privateKey: decrypted, passphrase: backupPass });
        if (ensureActiveSessionFingerprint(rid, lockGen, sessionRev) !== activeFp) {
          throw new Error("备份私钥导出期间活动会话已变更，结果已丢弃");
        }
        return { status: "ok", value: reEnc.armor() };
      }
      case "core_pgp_stage_decrypt": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const requestId = String(args.requestId ?? "");
        if (!requestId || requestId.length > 128) throw new Error("无效的暂存解密请求标识");
        const reqKey = `${rid}\0${requestId}`;
        if (pgpCancelledStageRequests.has(reqKey)) {
          pgpCancelledStageRequests.delete(reqKey);
          throw new Error("暂存解密请求已被取消，操作已中止");
        }
        if (
          pgpInFlightStageRequests.has(reqKey) ||
          [...pgpStaged.values()].some((v) => v.rendererId === rid && v.requestId === requestId)
        ) {
          throw new Error("重复的暂存解密请求标识");
        }
        if (pgpStaged.size + pgpInFlightStageRequests.size >= 32) {
          throw new Error("暂存私钥句柄数量已达上限");
        }
        const armoredPrivateKey = resolveKeyRefForAuth(rid, lockGen, String(args.armoredPrivateKey ?? ""));
        const passphrase = String(args.passphrase ?? "");
        pgpInFlightStageRequests.add(reqKey);
        try {
          if (/BEGIN PGP PUBLIC KEY BLOCK/i.test(armoredPrivateKey)) {
            if (pgpCancelledStageRequests.delete(reqKey)) throw new Error("暂存解密请求已被取消");
            if (pgpActiveRendererId !== rid || lockGen < pgpMinValidGen) throw new Error("私钥解密期间会话已锁定");
            return { status: "corrupted", reason: "检测到公钥块，请提供私钥" };
          }
          let key: openpgp.PrivateKey;
          try {
            key = await openpgp.readPrivateKey({ armoredKey: armoredPrivateKey });
          } catch (err) {
            if (pgpCancelledStageRequests.delete(reqKey)) throw new Error("暂存解密请求已被取消");
            if (pgpActiveRendererId !== rid || lockGen < pgpMinValidGen) throw new Error("私钥解密期间会话已锁定");
            return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥损坏" };
          }
          let unlocked = key;
          if (!key.isDecrypted()) {
            if (!passphrase) {
              if (pgpCancelledStageRequests.delete(reqKey)) throw new Error("暂存解密请求已被取消");
              if (pgpActiveRendererId !== rid || lockGen < pgpMinValidGen) throw new Error("私钥解密期间会话已锁定");
              return { status: "passphrase_mismatch", reason: "该私钥受口令保护，请输入口令" };
            }
            try {
              unlocked = await openpgp.decryptKey({ privateKey: key, passphrase });
            } catch (err) {
              if (pgpCancelledStageRequests.delete(reqKey)) throw new Error("暂存解密请求已被取消");
              if (pgpActiveRendererId !== rid || lockGen < pgpMinValidGen) throw new Error("私钥解密期间会话已锁定");
              if (isMockWrongPassphraseError(err)) {
                return { status: "passphrase_mismatch", reason: "口令错误，无法解锁私钥" };
              }
              return { status: "corrupted", reason: err instanceof Error ? err.message : "私钥解密失败" };
            }
          }
          if (pgpCancelledStageRequests.delete(reqKey)) {
            throw new Error("暂存私钥解密请求已取消，已安全丢弃暂存私钥");
          }
          if (pgpActiveRendererId !== rid || lockGen < pgpMinValidGen) {
            throw new Error("私钥解密期间会话已锁定，已安全丢弃暂存私钥");
          }
          if (pgpStaged.size >= 32) throw new Error("暂存私钥句柄数量已达上限");
          const handleId = `pgp_mock_h_${++pgpHandleSeq}`;
          const stageSeq = ++pgpStageSeq;
          const fingerprint = unlocked.getFingerprint().toLowerCase();
          pgpMaxSeenGen = Math.max(pgpMaxSeenGen, lockGen);
          pgpStaged.set(handleId, { key: unlocked, fingerprint, rendererId: rid, lockGen, stageSeq, requestId });
          return { status: "ok", value: { handleId, fingerprint, lockGen, stageSeq } };
        } finally {
          pgpInFlightStageRequests.delete(reqKey);
        }
      }
      case "core_pgp_cancel_stage_request": {
        const rid = ensureRenderer(args.rendererId);
        const requestId = String(args.requestId ?? "");
        const lockGen = Number(args.lockGen);
        if (!requestId || requestId.length > 128) throw new Error("无效的暂存解密请求标识");
        let removed = 0;
        for (const [k, v] of pgpStaged.entries()) {
          if (v.rendererId === rid && v.requestId === requestId && v.lockGen === lockGen) {
            pgpStaged.delete(k);
            removed += 1;
          }
        }
        const reqKey = `${rid}\0${requestId}`;
        if (removed === 0 && lockGen >= pgpMinValidGen) {
          pgpCancelledStageRequests.add(reqKey);
        }
        return removed;
      }
      case "core_pgp_commit_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = String(args.handleId ?? "");
        const lockGen = Number(args.lockGen);
        const expectedSessionRev = Number(args.expectedSessionRev);
        const commitToken = String(args.commitToken ?? "");
        if (!commitToken) throw new Error("无效的提交令牌");
        if (lockGen < pgpMinValidGen) {
          const existing = pgpStaged.get(handleId);
          if (existing && existing.lockGen < pgpMinValidGen) pgpStaged.delete(handleId);
          throw new Error("会话锁定代次已过期，拒绝提交暂存私钥");
        }
        if (expectedSessionRev !== pgpSessionRev) {
          throw new Error("会话状态修订号已变更，拒绝乱序或过期提交");
        }
        const entry = pgpStaged.get(handleId);
        if (!entry) throw new Error("暂存私钥句柄不存在或已被清理");
        if (entry.rendererId !== rid || entry.lockGen !== lockGen) {
          throw new Error("暂存私钥句柄与当前会话或锁定代次不匹配");
        }
        if (
          pgpActive &&
          !(lockGen > pgpActive.lockGen || (lockGen === pgpActive.lockGen && entry.stageSeq > pgpActive.stageSeq))
        ) {
          throw new Error("拒绝以更旧代次或更早暂存的私钥覆盖当前活动会话");
        }
        pgpStaged.delete(handleId);
        pgpMaxSeenGen = Math.max(pgpMaxSeenGen, lockGen);
        pgpSessionRev += 1;
        pgpActive = { ...entry, sessionRev: pgpSessionRev, commitToken };
        return { fingerprint: entry.fingerprint, sessionRev: pgpSessionRev };
      }
      case "core_pgp_revoke_commit_or_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = typeof args.handleId === "string" ? args.handleId : null;
        const commitToken = String(args.commitToken ?? "");
        const lockGen = Number(args.lockGen);
        if (handleId) {
          const st = pgpStaged.get(handleId);
          if (st && st.rendererId === rid) pgpStaged.delete(handleId);
        }
        if (
          pgpActive &&
          pgpActive.rendererId === rid &&
          pgpActive.lockGen === lockGen &&
          commitToken.length > 0 &&
          pgpActive.commitToken === commitToken
        ) {
          pgpActive = null;
          pgpSessionRev += 1;
        }
        return pgpSessionRev;
      }
      case "core_pgp_discard_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = String(args.handleId ?? "");
        const existing = pgpStaged.get(handleId);
        if (existing && existing.rendererId === rid) pgpStaged.delete(handleId);
        return null;
      }
      case "core_pgp_discard_staged_for_gen": {
        const rid = ensureRenderer(args.rendererId);
        const lockGen = Number(args.lockGen);
        let removed = 0;
        for (const [k, v] of pgpStaged.entries()) {
          if (v.rendererId === rid && v.lockGen === lockGen) {
            pgpStaged.delete(k);
            removed += 1;
          }
        }
        return removed;
      }
      case "core_pgp_lock": {
        const rid = ensureRenderer(args.rendererId);
        const minValidGen = Number(args.minValidGen);
        if (!Number.isSafeInteger(minValidGen) || minValidGen < 0) throw new Error("无效的 minValidGen");
        const prevFloor = pgpMinValidGen;
        pgpMinValidGen = Math.max(pgpMinValidGen, minValidGen);
        pgpMaxSeenGen = Math.max(pgpMaxSeenGen, pgpMinValidGen);
        const droppedActive = pgpActive !== null && pgpActive.lockGen < pgpMinValidGen;
        if (droppedActive) pgpActive = null;
        if (droppedActive || pgpMinValidGen > prevFloor) {
          pgpSessionRev += 1;
        }
        for (const [k, v] of pgpPendingKeys.entries()) {
          if (v.lockGen < pgpMinValidGen) pgpPendingKeys.delete(k);
        }
        for (const [k, v] of pgpStaged.entries()) {
          if (v.lockGen < pgpMinValidGen) pgpStaged.delete(k);
        }
        pqSessionRev += 1;
        clearAllPqState();
        return { floor: pgpMinValidGen, sessionRev: pgpSessionRev, pqSessionRev };
      }
      case "core_pgp_encrypt_for": {
        const rid = ensureRenderer(args.rendererId);
        const lockGen = Number(args.lockGen);
        const sessionRev = Number(args.sessionRev);
        if (
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.rendererId !== rid ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("私钥未解锁或会话已锁定");
        }
        const signingKey = pgpActive.key;
        const recipientPubArmor = String(args.recipientPubArmor ?? "");
        if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(recipientPubArmor)) throw new Error("收件人密钥不能是私钥");
        const encKey = await openpgp.readKey({ armoredKey: recipientPubArmor });
        if (encKey.isPrivate()) throw new Error("收件人密钥不能是私钥");
        const msg = await openpgp.createMessage({ binary: new TextEncoder().encode(String(args.plaintext ?? "")) });
        const ct = (await openpgp.encrypt({
          message: msg,
          encryptionKeys: encKey,
          signingKeys: signingKey,
          format: "binary",
        })) as Uint8Array;
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("操作期间私钥会话已锁定");
        }
        return u8ToB64(ct);
      }
      case "core_pgp_encrypt_for_many": {
        const rid = ensureRenderer(args.rendererId);
        const lockGen = Number(args.lockGen);
        const sessionRev = Number(args.sessionRev);
        if (
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.rendererId !== rid ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("私钥未解锁或会话已锁定");
        }
        const signingKey = pgpActive.key;
        const armors = Array.isArray(args.recipientPubArmors) ? (args.recipientPubArmors as string[]) : [];
        if (armors.length === 0) throw new Error("没有可用的收件人公钥");
        const encKeys = await Promise.all(
          armors.map(async (a) => {
            if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(a)) throw new Error("收件人密钥不能是私钥");
            const k = await openpgp.readKey({ armoredKey: a });
            if (k.isPrivate()) throw new Error("收件人密钥不能是私钥");
            return k;
          }),
        );
        const msg = await openpgp.createMessage({ binary: new TextEncoder().encode(String(args.plaintext ?? "")) });
        const ct = (await openpgp.encrypt({
          message: msg,
          encryptionKeys: encKeys,
          signingKeys: signingKey,
          format: "binary",
        })) as Uint8Array;
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("操作期间私钥会话已锁定");
        }
        return u8ToB64(ct);
      }
      case "core_pgp_encrypt_with_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = String(args.handleId ?? "");
        const lockGen = Number(args.lockGen);
        const entry = pgpStaged.get(handleId);
        if (lockGen < pgpMinValidGen || !entry || entry.rendererId !== rid || entry.lockGen !== lockGen) {
          throw new Error("暂存私钥句柄不存在或已失效");
        }
        const stageSeq = entry.stageSeq;
        const recipientPubArmor = String(args.recipientPubArmor ?? "");
        if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(recipientPubArmor)) throw new Error("收件人密钥不能是私钥");
        const encKey = await openpgp.readKey({ armoredKey: recipientPubArmor });
        if (encKey.isPrivate()) throw new Error("收件人密钥不能是私钥");
        const msg = await openpgp.createMessage({ binary: new TextEncoder().encode(String(args.plaintext ?? "")) });
        const ct = (await openpgp.encrypt({
          message: msg,
          encryptionKeys: encKey,
          signingKeys: entry.key,
          format: "binary",
        })) as Uint8Array;
        const after = pgpStaged.get(handleId);
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !after ||
          after.lockGen !== lockGen ||
          after.stageSeq !== stageSeq
        ) {
          throw new Error("加密期间暂存私钥句柄已释放或会话已锁定");
        }
        return u8ToB64(ct);
      }
      case "core_pgp_encrypt_with_armored": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const rawRef = String(args.senderPrivateKeyArmored ?? "");
        const { armor: resolved, isPending } = resolveEphemeralOrPendingOnly(rid, lockGen, rawRef);
        let signingKey = await openpgp.readPrivateKey({ armoredKey: resolved });
        const pass = String(args.passphrase ?? "");
        if (!signingKey.isDecrypted()) {
          signingKey = await openpgp.decryptKey({ privateKey: signingKey, passphrase: pass });
        }
        const recipientPubArmor = String(args.recipientPubArmor ?? "");
        if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(recipientPubArmor)) throw new Error("收件人密钥不能是私钥");
        const encKey = await openpgp.readKey({ armoredKey: recipientPubArmor });
        if (encKey.isPrivate()) throw new Error("收件人密钥不能是私钥");
        const msg = await openpgp.createMessage({ binary: new TextEncoder().encode(String(args.plaintext ?? "")) });
        const ct = (await openpgp.encrypt({
          message: msg,
          encryptionKeys: encKey,
          signingKeys: signingKey,
          format: "binary",
        })) as Uint8Array;
        ensureRendererAndGen(rid, lockGen);
        if (isPending && !pgpPendingKeys.has(rawRef)) {
          throw new Error("操作期间待提交私钥句柄已释放，结果已丢弃");
        }
        return u8ToB64(ct);
      }
      case "core_pgp_decrypt_from": {
        const rid = ensureRenderer(args.rendererId);
        const lockGen = Number(args.lockGen);
        const sessionRev = Number(args.sessionRev);
        if (
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.rendererId !== rid ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("私钥未解锁或会话已锁定");
        }
        const decryptionKey = pgpActive.key;
        const binary = strictB64ToU8(String(args.binaryB64 ?? ""));
        const message = await openpgp.readMessage({ binaryMessage: binary });
        let verificationKeys: openpgp.Key | undefined;
        if (typeof args.verificationPubArmor === "string" && args.verificationPubArmor.length > 0) {
          if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(args.verificationPubArmor)) {
            throw new Error("验签密钥不能是私钥");
          }
          const parsed = await openpgp.readKey({ armoredKey: args.verificationPubArmor });
          if (parsed.isPrivate()) throw new Error("验签密钥不能是私钥");
          verificationKeys = parsed;
        }
        const decryptedMsg = await message.decrypt([decryptionKey]);
        const unwrapped = decryptedMsg.unwrapCompressed();
        const lit = unwrapped.packets.findPacket(openpgp.enums.packet.literalData) as { format?: number } | undefined;
        const isBin = lit?.format === openpgp.enums.literal.binary;
        const verified = await openpgp.verify({
          message: unwrapped,
          verificationKeys: verificationKeys ?? [],
          format: "binary",
        });
        const sigs = verified.signatures ?? [];
        let signatureOk = false;
        let verifiedSignerKeyId: string | null = null;
        if (verificationKeys) {
          for (const s of sigs) {
            try {
              if ((await s.verified) === true) {
                signatureOk = true;
                verifiedSignerKeyId = mockKeyIdHex(s.keyID);
                break;
              }
            } catch {
              // ignore
            }
          }
        }
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("操作期间私钥会话已锁定");
        }
        const rawBytes = verified.data as Uint8Array;
        const text = isBin
          ? new TextDecoder("utf-8", { ignoreBOM: true }).decode(rawBytes)
          : new TextDecoder("utf-8", { ignoreBOM: false }).decode(rawBytes).replace(/\r\n/g, "\n");
        return {
          text,
          signatureOk,
          signerKeyId: verifiedSignerKeyId ?? (sigs.length > 0 ? mockKeyIdHex(sigs[0].keyID) : null),
        };
      }
      case "core_pgp_peek_signer_key_id": {
        const binary = strictB64ToU8(String(args.binaryB64 ?? ""));
        try {
          const message = await openpgp.readMessage({ binaryMessage: binary });
          const ids = message.getSigningKeyIDs();
          return ids.length > 0 ? mockKeyIdHex(ids[0]) : null;
        } catch {
          return null;
        }
      }
      case "core_pgp_sign_detached": {
        const rid = ensureRenderer(args.rendererId);
        const lockGen = Number(args.lockGen);
        const sessionRev = Number(args.sessionRev);
        if (
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.rendererId !== rid ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("私钥未解锁或会话已锁定");
        }
        const data = strictB64ToU8(String(args.dataB64 ?? ""));
        const msg = await openpgp.createMessage({ binary: data });
        const sig = (await openpgp.sign({
          message: msg,
          signingKeys: pgpActive.key,
          detached: true,
          format: "binary",
        })) as Uint8Array;
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !pgpActive ||
          pgpActive.lockGen !== lockGen ||
          pgpActive.sessionRev !== sessionRev
        ) {
          throw new Error("操作期间私钥会话已锁定");
        }
        return u8ToB64(sig);
      }
      case "core_pgp_sign_detached_with_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = String(args.handleId ?? "");
        const lockGen = Number(args.lockGen);
        const entry = pgpStaged.get(handleId);
        if (lockGen < pgpMinValidGen || !entry || entry.rendererId !== rid || entry.lockGen !== lockGen) {
          throw new Error("暂存私钥句柄不存在或已失效");
        }
        const stageSeq = entry.stageSeq;
        const data = strictB64ToU8(String(args.dataB64 ?? ""));
        const msg = await openpgp.createMessage({ binary: data });
        const sig = (await openpgp.sign({
          message: msg,
          signingKeys: entry.key,
          detached: true,
          format: "binary",
        })) as Uint8Array;
        const after = pgpStaged.get(handleId);
        if (
          pgpActiveRendererId !== rid ||
          lockGen < pgpMinValidGen ||
          !after ||
          after.lockGen !== lockGen ||
          after.stageSeq !== stageSeq
        ) {
          throw new Error("签名期间暂存私钥句柄已释放或会话已锁定");
        }
        return u8ToB64(sig);
      }
      case "core_pgp_sign_detached_with_armored": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const rawRef = String(args.armoredPrivateKey ?? "");
        const { armor: resolved, isPending } = resolveEphemeralOrPendingOnly(rid, lockGen, rawRef);
        const data = strictB64ToU8(String(args.dataB64 ?? ""));
        let key = await openpgp.readPrivateKey({ armoredKey: resolved });
        const pass = String(args.passphrase ?? "");
        if (!key.isDecrypted()) key = await openpgp.decryptKey({ privateKey: key, passphrase: pass });
        const msg = await openpgp.createMessage({ binary: data });
        const sig = (await openpgp.sign({
          message: msg,
          signingKeys: key,
          detached: true,
          format: "binary",
        })) as Uint8Array;
        ensureRendererAndGen(rid, lockGen);
        if (isPending && !pgpPendingKeys.has(rawRef)) {
          throw new Error("操作期间待提交私钥句柄已释放，结果已丢弃");
        }
        return u8ToB64(sig);
      }
      case "core_pgp_verify_detached": {
        const data = strictB64ToU8(String(args.dataB64 ?? ""));
        const sigB64 = String(args.sigB64 ?? "");
        const armoredPublicKey = String(args.armoredPublicKey ?? "");
        try {
          if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(armoredPublicKey)) return false;
          const key = await openpgp.readKey({ armoredKey: armoredPublicKey });
          if (key.isPrivate()) return false;
          const sigBytes = strictB64ToU8(sigB64);
          if (sigBytes.byteLength === 0) return false;
          const msg = await openpgp.createMessage({ binary: data });
          const sig = await openpgp.readSignature({ binarySignature: sigBytes });
          const res = await openpgp.verify({ message: msg, verificationKeys: key, signature: sig });
          if (!res.signatures.length) return false;
          return (await res.signatures[0].verified) === true;
        } catch {
          return false;
        }
      }
      case "core_pgp_safety_number_v1": {
        return mockSafetyNumberV1(String(args.fprA ?? ""), String(args.fprB ?? ""));
      }
      case "core_pq_create_keyring": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPqPendingIssuance(rid, lockGen);
        try {
          const passphrase = String(args.passphrase ?? "");
          const kr = createKeyring();
          if (typeof args.nowMs === "number" && Number.isSafeInteger(args.nowMs)) {
            kr.createdAt = args.nowMs;
          }
          const protectedJson = await protectKeyringWebCrypto(kr, passphrase);
          const pendingPqHandle = finishPqPendingIssuance(resv, protectedJson)!;
          return { pendingPqHandle, meta: pqPublicMetaFromKeyring(kr) };
        } catch (err) {
          finishPqPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pq_discard_pending": {
        const rid = ensureRenderer(args.rendererId);
        const token = String(args.handle ?? "");
        const existing = pqPendingKeys.get(token);
        if (existing && existing.rendererId === rid) {
          pqPendingKeys.delete(token);
        }
        return null;
      }
      case "core_pq_stage_unprotect": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const requestId = String(args.requestId ?? "");
        if (!requestId || requestId.length > 128) throw new Error("PQ 解封请求标识无效");
        const reqKey = `${rid}:${requestId}`;
        if (pqStaged.size + pqInFlightStageRequests.size >= 16) {
          throw new Error("待提交 PQ 暂存句柄数量已达上限");
        }
        if (
          pqInFlightStageRequests.has(reqKey) ||
          [...pqStaged.values()].some((e) => e.rendererId === rid && e.requestId === requestId)
        ) {
          throw new Error("重复的 PQ 暂存解封请求标识");
        }
        pqCancelledStageRequests.delete(reqKey);
        pqInFlightStageRequests.add(reqKey);
        try {
          const storedJson = resolvePqRefForAuth(rid, lockGen, String(args.pqRef ?? ""));
          const passphrase = String(args.passphrase ?? "");
          let wasLegacyPlaintext = true;
          try {
            const p = JSON.parse(storedJson) as Record<string, unknown>;
            if (p && typeof p === "object" && isSupportedKeyringEncAlg(p.enc)) {
              wasLegacyPlaintext = false;
            }
          } catch {
            // let unprotect classify as corrupted
          }
          const outcome = await unprotectKeyringDetailedWebCrypto(storedJson, passphrase);
          pqInFlightStageRequests.delete(reqKey);
          if (pqCancelledStageRequests.has(reqKey)) {
            pqCancelledStageRequests.delete(reqKey);
            throw new Error("PQ 密钥环解封请求已被取消，暂存句柄已释放");
          }
          if (outcome.status === "passphrase_mismatch") {
            ensureRendererAndGen(rid, lockGen);
            return { status: "passphrase_mismatch", reason: outcome.reason };
          }
          if (outcome.status === "corrupted") {
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: outcome.reason };
          }
          ensureRendererAndGen(rid, lockGen);
          const dek = deriveLocalDek(outcome.keyring);
          const meta = pqPublicMetaFromKeyring(outcome.keyring);
          const handleId = `pq_s_mock_${++pqHandleSeq}`;
          const stageSeq = ++pqStageSeq;
          pqStaged.set(handleId, {
            keyring: outcome.keyring,
            localDek: dek,
            meta,
            rendererId: rid,
            lockGen,
            stageSeq,
            requestId,
          });
          return {
            status: "ok",
            value: { handleId, meta, lockGen, stageSeq, wasLegacyPlaintext },
          };
        } catch (err) {
          pqInFlightStageRequests.delete(reqKey);
          pqCancelledStageRequests.delete(reqKey);
          throw err;
        }
      }
      case "core_pq_cancel_stage_request": {
        const rid = ensureRenderer(args.rendererId);
        const requestId = String(args.requestId ?? "");
        const lockGen = Number(args.lockGen);
        let removed = 0;
        for (const [k, v] of pqStaged.entries()) {
          if (v.rendererId === rid && v.requestId === requestId && v.lockGen === lockGen) {
            zeroizeBytes(v.localDek);
            pqStaged.delete(k);
            removed += 1;
          }
        }
        const reqKey = `${rid}:${requestId}`;
        if (pqInFlightStageRequests.has(reqKey)) {
          pqCancelledStageRequests.add(reqKey);
        }
        return removed;
      }
      case "core_pq_discard_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = String(args.handleId ?? "");
        const entry = pqStaged.get(handleId);
        if (entry && entry.rendererId === rid) {
          zeroizeBytes(entry.localDek);
          pqStaged.delete(handleId);
        }
        return null;
      }
      case "core_pq_commit_staged": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const handleId = String(args.handleId ?? "");
        const expectedRev = Number(args.expectedPqSessionRev);
        const commitToken = String(args.commitToken ?? "");
        if (!commitToken || commitToken.length > 128) throw new Error("PQ 提交令牌无效");
        const entry = pqStaged.get(handleId);
        if (!entry || entry.rendererId !== rid || entry.lockGen !== lockGen) {
          throw new Error("待提交 PQ 暂存句柄不存在或已失效");
        }
        if (expectedRev !== pqSessionRev) {
          throw new Error("PQ 会话修订号不匹配，已拒绝提交");
        }
        if (pqActive && pqActive.lockGen === lockGen && entry.stageSeq <= pqActive.stageSeq) {
          throw new Error("检测到过期的 PQ 暂存提交顺序，已拒绝提交");
        }
        pqStaged.delete(handleId);
        if (pqActive) zeroizeBytes(pqActive.localDek);
        pqSessionRev += 1;
        pqActive = {
          keyring: entry.keyring,
          localDek: entry.localDek,
          meta: entry.meta,
          rendererId: rid,
          lockGen,
          sessionRev: pqSessionRev,
          stageSeq: entry.stageSeq,
          commitToken,
        };
        return { meta: entry.meta, pqSessionRev };
      }
      case "core_pq_revoke_commit_or_staged": {
        const rid = ensureRenderer(args.rendererId);
        const handleId = typeof args.handleId === "string" ? args.handleId : null;
        const commitToken = String(args.commitToken ?? "");
        const lockGen = Number(args.lockGen);
        if (handleId) {
          const entry = pqStaged.get(handleId);
          if (entry && entry.rendererId === rid) {
            zeroizeBytes(entry.localDek);
            pqStaged.delete(handleId);
          }
        }
        if (
          pqActive &&
          pqActive.rendererId === rid &&
          pqActive.lockGen === lockGen &&
          pqActive.commitToken === commitToken
        ) {
          zeroizeBytes(pqActive.localDek);
          pqActive = null;
          pqSessionRev += 1;
        }
        return pqSessionRev;
      }
      case "core_pq_verify_passphrase": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const storedJson = resolvePqRefForAuth(rid, lockGen, String(args.pqRef ?? ""));
        const passphrase = String(args.passphrase ?? "");
        const outcome = await unprotectKeyringDetailedWebCrypto(storedJson, passphrase);
        ensureRendererAndGen(rid, lockGen);
        if (outcome.status === "ok") return { status: "ok", value: null };
        if (outcome.status === "passphrase_mismatch") {
          return { status: "passphrase_mismatch", reason: outcome.reason };
        }
        return { status: "corrupted", reason: outcome.reason };
      }
      case "core_pq_reprotect": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const resv = beginPqPendingIssuance(rid, lockGen);
        try {
          const storedJson = resolvePqRefForAuth(rid, lockGen, String(args.pqRef ?? ""));
          const oldPass = String(args.oldPass ?? "");
          const newPass = String(args.newPass ?? "");
          const outcome = await unprotectKeyringDetailedWebCrypto(storedJson, oldPass);
          if (outcome.status === "passphrase_mismatch") {
            finishPqPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "passphrase_mismatch", reason: outcome.reason };
          }
          if (outcome.status === "corrupted") {
            finishPqPendingIssuance(resv, null);
            ensureRendererAndGen(rid, lockGen);
            return { status: "corrupted", reason: outcome.reason };
          }
          const protectedJson = await protectKeyringWebCrypto(outcome.keyring, newPass);
          const pendingPqHandle = finishPqPendingIssuance(resv, protectedJson)!;
          return {
            status: "ok",
            value: { pendingPqHandle, meta: pqPublicMetaFromKeyring(outcome.keyring) },
          };
        } catch (err) {
          finishPqPendingIssuance(resv, null);
          throw err;
        }
      }
      case "core_pq_stage_rotate_kem": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const rev = Number(args.pqSessionRev);
        const requestId = String(args.requestId ?? "");
        const target = resolvePqTarget(rid, lockGen, rev, null);
        const resv = beginPqPendingIssuance(rid, lockGen);
        const reqKey = `${rid}:${requestId}`;
        pqInFlightStageRequests.add(reqKey);
        try {
          const graceDays = typeof args.graceDays === "number" ? args.graceDays : 14;
          const nowMs = typeof args.nowMs === "number" ? args.nowMs : Date.now();
          const rotated = rotateKeyring(target.keyring, graceDays, nowMs);
          const protectedJson = await protectKeyringWebCrypto(rotated, String(args.passphrase ?? ""));
          target.checkStillValid();
          pqInFlightStageRequests.delete(reqKey);
          if (pqCancelledStageRequests.has(reqKey)) {
            pqCancelledStageRequests.delete(reqKey);
            throw new Error("PQ 轮换请求已被取消");
          }
          const pendingPqHandle = finishPqPendingIssuance(resv, protectedJson)!;
          const meta = pqPublicMetaFromKeyring(rotated);
          const handleId = `pq_s_mock_${++pqHandleSeq}`;
          const stageSeq = ++pqStageSeq;
          pqStaged.set(handleId, {
            keyring: rotated,
            localDek: new Uint8Array(target.localDek),
            meta,
            rendererId: rid,
            lockGen,
            stageSeq,
            requestId,
          });
          return { pendingPqHandle, handleId, meta, lockGen, stageSeq };
        } catch (err) {
          pqInFlightStageRequests.delete(reqKey);
          pqCancelledStageRequests.delete(reqKey);
          finishPqPendingIssuance(resv, null);
          throw err;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_stage_prune_retiring_kem": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const rev = Number(args.pqSessionRev);
        const requestId = String(args.requestId ?? "");
        const target = resolvePqTarget(rid, lockGen, rev, null);
        const nowMs = typeof args.nowMs === "number" ? args.nowMs : Date.now();
        const pruned = pruneExpiredRetiringEpochs(target.keyring, nowMs);
        if (!pruned) {
          zeroizeBytes(target.localDek);
          target.checkStillValid();
          return null;
        }
        const resv = beginPqPendingIssuance(rid, lockGen);
        const reqKey = `${rid}:${requestId}`;
        pqInFlightStageRequests.add(reqKey);
        try {
          const protectedJson = await protectKeyringWebCrypto(pruned, String(args.passphrase ?? ""));
          target.checkStillValid();
          pqInFlightStageRequests.delete(reqKey);
          if (pqCancelledStageRequests.has(reqKey)) {
            pqCancelledStageRequests.delete(reqKey);
            throw new Error("PQ 清理请求已被取消");
          }
          const pendingPqHandle = finishPqPendingIssuance(resv, protectedJson)!;
          const meta = pqPublicMetaFromKeyring(pruned);
          const handleId = `pq_s_mock_${++pqHandleSeq}`;
          const stageSeq = ++pqStageSeq;
          pqStaged.set(handleId, {
            keyring: pruned,
            localDek: new Uint8Array(target.localDek),
            meta,
            rendererId: rid,
            lockGen,
            stageSeq,
            requestId,
          });
          return { pendingPqHandle, handleId, meta, lockGen, stageSeq };
        } catch (err) {
          pqInFlightStageRequests.delete(reqKey);
          pqCancelledStageRequests.delete(reqKey);
          finishPqPendingIssuance(resv, null);
          throw err;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_export_protected_keyring": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const backupPass = String(args.backupPassphrase ?? "");
        if ([...backupPass].length < 6) {
          throw new Error("请为完整身份备份设置至少 6 位加密口令");
        }
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, null);
        const nowMs = typeof args.nowMs === "number" ? args.nowMs : Date.now();
        try {
          const scrubbed = pruneExpiredRetiringEpochs(target.keyring, nowMs) ?? target.keyring;
          const protectedJson = await protectKeyringWebCrypto(scrubbed, backupPass);
          target.checkStillValid();
          return protectedJson;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_build_bundle": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const req = (args.req ?? {}) as {
            pgpPublic: string;
            pgpFpr?: string | null;
            pgpSig?: string | null;
            gen?: number | null;
            certs?: Cert[];
            revocations?: Revocation[];
          };
          const bundle = buildBundle({
            pgpPublic: req.pgpPublic,
            pgpFpr: req.pgpFpr ?? undefined,
            pgpSig: req.pgpSig ?? undefined,
            gen: req.gen ?? undefined,
            keyring: target.keyring,
            certs: req.certs ?? [],
            revocations: req.revocations ?? [],
          });
          target.checkStillValid();
          return bundle;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_sign_cert": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, null);
        try {
          const req = (args.req ?? {}) as {
            issuerFpr: string;
            org: string;
            subject: string;
            subjectPq: string;
            role: "root" | "admin" | "member";
            days?: number | null;
          };
          const cert = issueCert(
            {
              keys: { edSk: unb64(target.keyring.edSk), pqSk: unb64(target.keyring.mldsaSk) },
              issuerFpr: req.issuerFpr,
            },
            {
              org: req.org,
              subject: req.subject,
              subjectPq: req.subjectPq,
              role: req.role,
              days: req.days ?? undefined,
            },
          );
          target.checkStillValid();
          return cert;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_sign_revocation": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, null);
        try {
          const rev = issueRevocation(
            {
              keys: { edSk: unb64(target.keyring.edSk), pqSk: unb64(target.keyring.mldsaSk) },
              issuerFpr: String(args.issuerFpr ?? ""),
            },
            {
              subject: String(args.subject ?? ""),
              reason: String(args.reason ?? ""),
            },
          );
          target.checkStillValid();
          return rev;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_seal_v2": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, null);
        try {
          const recipients = (args.recipients ?? []) as Array<{ fpr: string; bundle: BundleV2 }>;
          const seal = sealV2(
            String(args.text ?? ""),
            { fpr: String(args.senderFpr ?? ""), keyring: target.keyring },
            recipients,
            {
              bundle: (args.bundle ?? undefined) as BundleV2 | undefined,
              ctx: (args.ctx ?? undefined) as SealContext | undefined,
              nowMs: typeof args.nowMs === "number" ? args.nowMs : undefined,
              padBucket: Boolean(args.padBucket),
            },
          );
          target.checkStillValid();
          return seal;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_pq_open_seal_v2": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, null);
        try {
          const wireOpts = (args.opts ?? {}) as {
            nowMs?: number;
            expectedFrom?: string | null;
            expectedRoomId?: string | null;
            expectedMsgId?: string | null;
            currentSenderBundleGen?: number | null;
            requireRecipients?: boolean;
          };
          const opened = openSealV2(
            args.seal as SealV2,
            { fpr: String(args.myFpr ?? ""), keyring: target.keyring },
            { edPk: String(args.senderEdPk ?? ""), mldsaPk: String(args.senderMldsaPk ?? "") },
            {
              now: wireOpts.nowMs ?? Date.now(),
              expectedFrom: wireOpts.expectedFrom ?? undefined,
              expectedRoomId: wireOpts.expectedRoomId ?? undefined,
              expectedMsgId: wireOpts.expectedMsgId ?? undefined,
              currentSenderBundleGen: wireOpts.currentSenderBundleGen ?? undefined,
              requireRecipients: Boolean(wireOpts.requireRecipients),
            },
          );
          target.checkStillValid();
          return {
            text: opened.text,
            ts: opened.ts,
            sigOk: opened.sigOk,
            viaRetiringKey: opened.viaRetiringKey,
            bundleUpdated: opened.bundleUpdated,
            sbAuthentic: opened.sbAuthentic,
            contextOk: opened.contextOk,
            ctx: opened.ctx ?? null,
          };
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_encrypt_string": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const enc = encryptLocalString(target.localDek, String(args.plain ?? ""), String(args.aadScope ?? "text"));
          target.checkStillValid();
          return enc;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_decrypt_string": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const plain = decryptLocalString(target.localDek, String(args.stored ?? ""), String(args.aadScope ?? "text"), {
            allowLegacyPlaintext: Boolean(args.allowLegacyPlaintext),
          });
          target.checkStillValid();
          return plain;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_encrypt_strings_batch": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const items = (args.items ?? []) as Array<{ plain: string; aadScope: string }>;
          const out = items.map((it) => encryptLocalString(target.localDek, it.plain, it.aadScope));
          target.checkStillValid();
          return out;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_decrypt_strings_batch": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const items = (args.items ?? []) as Array<{
            stored: string;
            aadScope: string;
            allowLegacyPlaintext?: boolean;
          }>;
          const out = items.map((it) =>
            decryptLocalString(target.localDek, it.stored, it.aadScope, {
              allowLegacyPlaintext: Boolean(it.allowLegacyPlaintext),
            }),
          );
          target.checkStillValid();
          return out;
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_encrypt_attachment_chunk": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const plain = strictB64ToU8(String(args.plainB64 ?? ""));
          const frame = encryptLocalAttachmentChunk(
            target.localDek,
            String(args.storageId ?? ""),
            Number(args.chunkIdx ?? 0),
            plain,
            Number(args.totalChunks ?? 0),
          );
          target.checkStillValid();
          return u8ToB64(frame);
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_local_decrypt_attachment_chunk": {
        const { rid, lockGen } = ensureRendererAndGen(args.rendererId, args.lockGen);
        const target = resolvePqTarget(rid, lockGen, args.pqSessionRev, args.handleId);
        try {
          const stored = strictB64ToU8(String(args.storedB64 ?? ""));
          const detail = decryptLocalAttachmentChunkDetailed(
            target.localDek,
            String(args.storageId ?? ""),
            Number(args.chunkIdx ?? 0),
            stored,
            {
              requireEncrypted: Boolean(args.requireEncrypted),
              expectedTotalChunks:
                typeof args.expectedTotalChunks === "number" ? args.expectedTotalChunks : undefined,
            },
          );
          target.checkStillValid();
          return {
            plainB64: u8ToB64(detail.plain),
            format: detail.format,
            isFinal: detail.isFinal,
            totalChunks: detail.totalChunks,
          };
        } finally {
          zeroizeBytes(target.localDek);
        }
      }
      case "core_send_local_notification":
        return true;
      case "core_update_download_asset": {
        const pref = typeof args.preferredRoute === "string" ? args.preferredRoute : "gh-proxy.com";
        const effectiveRoute =
          args.expectedSha256 && (pref === "gh-proxy.com" || pref === "ghproxy.net")
            ? pref
            : "github";
        return {
          path: `/tmp/updates/Pigeon_mock.dmg`,
          sha256: typeof args.expectedSha256 === "string" && args.expectedSha256 ? args.expectedSha256 : "a".repeat(64),
          size: Number(args.expectedSize ?? 0),
          route: effectiveRoute,
          verified: Boolean(args.expectedSha256),
        };
      }
      case "core_update_cancel_download":
        return true;
      case "core_update_install_file":
        return null;
      default:
        throw new Error(`Unexpected invoke: ${cmd}`);
    }
  };

  return { db, invoke, reset };
}
