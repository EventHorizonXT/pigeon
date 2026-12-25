// 抗量子密钥环（PqKeyring）与本地静态加密密钥（localDek）会话隔离桥接层（Phase 4）：
// - Tauri 桌面/移动端（存在 __TAURI_INTERNALS__.invoke）：
//   全部 PQ 密钥环生成/解封/重加密/轮换/备份导出、Bundle v2 / Cert / Revocation 双签名、
//   PigeonSeal v2 封包/解包、以及本地静态字符串与 PGA2 附件分片加解密均严格经由纯 Rust
//   `pigeon-core`（PqSessionStore）执行。私钥字段（edSk/mldsaSk/kem.sk/kem.xSk）与 32B
//   localDek 严禁跨越 IPC 进入 WebView JS；发生原生 IPC 错误时严格 fail-closed，绝不静默回退 JS。
// - Web / PWA / 非 Tauri 环境：
//   透明使用本地 WebCrypto / @noble 实现，将 PqKeyring 与 localDek 严格封装在本模块内，
//   锁定或重置时立即覆零并丢弃，对外接口与原生端保持完全一致。
import { invoke } from "@tauri-apps/api/core";
import {
  b64,
  buildBundle,
  createKeyring,
  decodeStrictB64,
  earliestRetiringExpiryMs,
  issueCert,
  issueRevocation,
  isSupportedKeyringEncAlg,
  KEYRING_ENC_ALG,
  KEYRING_ENC_ALG_V2,
  KeyringCorruptedError,
  KeyringPassphraseError,
  keyringFingerprint,
  keyringIdentityAnchor,
  MAX_KEYRING_STORED_BYTES,
  protectKeyringWebCrypto,
  pruneExpiredRetiringEpochs,
  rotateKeyring,
  unb64,
  unprotectKeyringWebCrypto,
  type BundleV2,
  type Cert,
  type PqKeyring,
  type Revocation,
} from "./bundle";
import {
  decryptLocalAttachmentChunkDetailed,
  decryptLocalString,
  deriveLocalDek,
  encryptLocalAttachmentChunk,
  encryptLocalString,
  LocalAttachmentIntegrityError,
  LocalCryptoUnavailableError,
  zeroizeBytes,
  type DecryptChunkOptions,
  type DecryptedChunkMeta,
  type LocalAttachmentFormat,
} from "./localCrypto";
import {
  awaitNativePendingLock,
  ensureNativeSessionReadyForPq,
  getNativeSessionSyncState,
  hasNativeCoreBridge,
  markNativeSessionUnsyncedForRenderer,
  registerSessionSyncListener,
  StaleUnlockSessionError,
  updateClientPqSessionRev,
} from "./pgp";
import {
  openSealV2,
  sealV2,
  type OpenSealOptions,
  type SealContext,
  type SealOpenResult,
  type SealRecipientInput,
  type SealV2,
} from "./seal";

/** 原生模式下驻留于 Rust 的待提交受保护 PQ 密钥环不透明句柄前缀（绝不含私钥正文） */
export const PENDING_PQ_HANDLE_PREFIX = "__PIGEON_PQ_HANDLE__:";
/** 原生模式下代表已持久化至本地 SQLite 的 PQ 密钥环非敏感占位引用 */
export const STORED_PQ_SENTINEL = "__PIGEON_PQ_STORED__";

const MAX_LOCAL_CHUNK_BYTES = 8 * 1024 * 1024;
const HEX64_RE = /^[0-9a-f]{64}$/;
const SECRET_FIELD_NAMES = new Set(["edSk", "mldsaSk", "xSk", "localDek"]);

/** PQ 密钥环非敏感公开元数据（仅含公钥、代次、时间戳与公开指纹/锚点，绝不含任何私钥材料） */
export interface PqPublicMeta {
  edPk: string;
  mldsaPk: string;
  kemPk: string;
  xPk: string;
  gen: number;
  createdAt: number;
  kemCreatedAt: number;
  earliestRetiringExpiryMs: number;
  retiringCount: number;
  pqAnchor: string;
  pqFpr: string;
}

/** 未提交的局部解封 PQ 会话句柄：原生端仅持有不透明 handleId 与公开元数据 */
export type LocalPqHandle =
  | {
      kind: "native";
      handleId: string;
      meta: PqPublicMeta;
      lockGen: number;
      stageSeq: number;
      rendererId: string;
      wasLegacyPlaintext: boolean;
    }
  | {
      kind: "web";
      keyring: PqKeyring;
      localDek: Uint8Array;
      meta: PqPublicMeta;
      lockGen: number;
      wasLegacyPlaintext: boolean;
      discarded: boolean;
    };

export interface PqCreateOutput {
  /** 原生端为 `__PIGEON_PQ_HANDLE__:<hex>`；Web 端为已加密/编码的持久化 JSON 字符串 */
  pqKeysRef: string;
  meta: PqPublicMeta;
}

export interface PqRotateStageOutput {
  pqKeysRef: string;
  stagedHandle: LocalPqHandle;
  meta: PqPublicMeta;
}

export interface BuildBundleSessionRequest {
  pgpPublic: string;
  pgpFpr?: string | null;
  pgpSig?: string | null;
  gen?: number;
  certs?: Cert[];
  revocations?: Revocation[];
}

export interface SignCertSessionRequest {
  issuerFpr: string;
  org: string;
  subject: string;
  subjectPq: string;
  role: "root" | "admin" | "member";
  days?: number;
  nowMs?: number;
}

export interface LocalEncryptBatchItem {
  plain: string;
  aadScope: string;
}

export interface LocalDecryptBatchItem {
  stored: string;
  aadScope: string;
  allowLegacyPlaintext?: boolean;
}

// ---------- 严格 IPC 响应校验工具（fail-closed） ----------

function isNonNegativeSafeInt(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0;
}

function assertExactKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const keys = Object.keys(obj);
  if (keys.length !== allowed.length || !allowed.every((k) => Object.prototype.hasOwnProperty.call(obj, k))) {
    throw new Error(`原生 PQ 核心返回了非法或包含未知字段的 ${label} 响应结构`);
  }
}

function assertNoSecretFieldsDeep(val: unknown, label: string, depth = 0): void {
  if (depth > 16 || val === null || typeof val !== "object") return;
  if (Array.isArray(val)) {
    for (const item of val) assertNoSecretFieldsDeep(item, label, depth + 1);
    return;
  }
  const rec = val as Record<string, unknown>;
  for (const [k, v] of Object.entries(rec)) {
    if (SECRET_FIELD_NAMES.has(k)) {
      throw new Error(`原生 PQ 核心在 ${label} 中暴露了禁止传输的私钥字段 ${k}`);
    }
    if (k === "sk" && typeof v === "string" && v.length > 0) {
      throw new Error(`原生 PQ 核心在 ${label} 中暴露了禁止传输的 KEM 私钥字段`);
    }
    assertNoSecretFieldsDeep(v, label, depth + 1);
  }
}

function assertFixedB64(raw: unknown, expectedBytes: number, label: string): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error(`原生 PQ 核心返回的 ${label} 缺失`);
  }
  const bytes = decodeStrictB64(raw);
  if (bytes.byteLength !== expectedBytes) {
    throw new Error(`原生 PQ 核心返回的 ${label} 字节长度异常`);
  }
  return raw;
}

function validatePqPublicMeta(raw: unknown, label: string): PqPublicMeta {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`原生 PQ 核心返回了无效的 ${label} 元数据结构`);
  }
  const obj = raw as Record<string, unknown>;
  assertExactKeys(
    obj,
    [
      "edPk",
      "mldsaPk",
      "kemPk",
      "xPk",
      "gen",
      "createdAt",
      "kemCreatedAt",
      "earliestRetiringExpiryMs",
      "retiringCount",
      "pqAnchor",
      "pqFpr",
    ],
    label,
  );
  const edPk = assertFixedB64(obj.edPk, 32, `${label}.edPk`);
  const mldsaPk = assertFixedB64(obj.mldsaPk, 1952, `${label}.mldsaPk`);
  const kemPk = assertFixedB64(obj.kemPk, 1184, `${label}.kemPk`);
  const xPk = assertFixedB64(obj.xPk, 32, `${label}.xPk`);
  if (
    typeof obj.gen !== "number" ||
    !Number.isSafeInteger(obj.gen) ||
    obj.gen < 1 ||
    obj.gen > 0xffff_ffff
  ) {
    throw new Error(`原生 PQ 核心返回的 ${label}.gen 非法`);
  }
  if (typeof obj.createdAt !== "number" || !Number.isSafeInteger(obj.createdAt)) {
    throw new Error(`原生 PQ 核心返回的 ${label}.createdAt 非法`);
  }
  if (typeof obj.kemCreatedAt !== "number" || !Number.isSafeInteger(obj.kemCreatedAt)) {
    throw new Error(`原生 PQ 核心返回的 ${label}.kemCreatedAt 非法`);
  }
  if (
    typeof obj.earliestRetiringExpiryMs !== "number" ||
    !Number.isSafeInteger(obj.earliestRetiringExpiryMs) ||
    obj.earliestRetiringExpiryMs < 0
  ) {
    throw new Error(`原生 PQ 核心返回的 ${label}.earliestRetiringExpiryMs 非法`);
  }
  if (
    typeof obj.retiringCount !== "number" ||
    !Number.isSafeInteger(obj.retiringCount) ||
    obj.retiringCount < 0 ||
    obj.retiringCount > 64
  ) {
    throw new Error(`原生 PQ 核心返回的 ${label}.retiringCount 非法`);
  }
  if (typeof obj.pqAnchor !== "string" || !HEX64_RE.test(obj.pqAnchor)) {
    throw new Error(`原生 PQ 核心返回的 ${label}.pqAnchor 非法`);
  }
  if (typeof obj.pqFpr !== "string" || !HEX64_RE.test(obj.pqFpr)) {
    throw new Error(`原生 PQ 核心返回的 ${label}.pqFpr 非法`);
  }
  return {
    edPk,
    mldsaPk,
    kemPk,
    xPk,
    gen: obj.gen,
    createdAt: obj.createdAt,
    kemCreatedAt: obj.kemCreatedAt,
    earliestRetiringExpiryMs: obj.earliestRetiringExpiryMs,
    retiringCount: obj.retiringCount,
    pqAnchor: obj.pqAnchor,
    pqFpr: obj.pqFpr,
  };
}

function assertOpaquePendingPqHandle(raw: unknown, label: string): string {
  if (
    typeof raw !== "string" ||
    !raw.startsWith(PENDING_PQ_HANDLE_PREFIX) ||
    raw.length <= PENDING_PQ_HANDLE_PREFIX.length ||
    raw.includes("{") ||
    raw.includes("edSk") ||
    raw.includes("mldsaSk")
  ) {
    throw new Error(`原生 PQ 核心返回了非法的 ${label}（禁止跨越 IPC 暴露 PQ 密钥环正文）`);
  }
  return raw;
}

function parseNativePqUnlockOutcome<T>(
  raw: unknown,
  validateValue: (value: unknown) => T,
  label: string,
): T {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`原生 PQ 核心返回了无效的 ${label} 响应格式`);
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (obj.status === "ok") {
    if (keys.length !== 2 || !("value" in obj) || "reason" in obj) {
      throw new Error(`原生 PQ 核心返回了矛盾或包含未知字段的 ${label} 成功响应结构`);
    }
    return validateValue(obj.value);
  }
  if (obj.status === "passphrase_mismatch") {
    if (
      keys.length !== 2 ||
      !("reason" in obj) ||
      "value" in obj ||
      typeof obj.reason !== "string" ||
      obj.reason.length === 0
    ) {
      throw new Error(`原生 PQ 核心返回了损坏或包含未知字段的 ${label} 口令不匹配响应`);
    }
    throw new KeyringPassphraseError(obj.reason);
  }
  if (obj.status === "corrupted") {
    if (
      keys.length !== 2 ||
      !("reason" in obj) ||
      "value" in obj ||
      typeof obj.reason !== "string" ||
      obj.reason.length === 0
    ) {
      throw new Error(`原生 PQ 核心返回了损坏或包含未知字段的 ${label} 损坏响应`);
    }
    throw new KeyringCorruptedError(obj.reason);
  }
  throw new Error(`原生 PQ 核心返回了未知或损坏的 ${label} 状态`);
}

function parsePqCreateResult(raw: unknown, label: string): PqCreateOutput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`原生 PQ 核心返回了无效的 ${label} 响应格式`);
  }
  const obj = raw as Record<string, unknown>;
  assertExactKeys(obj, ["pendingPqHandle", "meta"], label);
  const pqKeysRef = assertOpaquePendingPqHandle(obj.pendingPqHandle, `${label}.pendingPqHandle`);
  const meta = validatePqPublicMeta(obj.meta, `${label}.meta`);
  return { pqKeysRef, meta };
}

function parsePqStageResult(
  raw: unknown,
  rendererId: string,
  expectedLockGen: number,
  label: string,
): Extract<LocalPqHandle, { kind: "native" }> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`原生 PQ 核心返回了无效的 ${label} 响应格式`);
  }
  const obj = raw as Record<string, unknown>;
  assertExactKeys(obj, ["handleId", "meta", "lockGen", "stageSeq", "wasLegacyPlaintext"], label);
  if (typeof obj.handleId !== "string" || !obj.handleId.startsWith("pq_s_") || obj.handleId.length <= 5) {
    throw new Error(`原生 PQ 核心返回了非法的 ${label}.handleId`);
  }
  if (!isNonNegativeSafeInt(obj.lockGen) || obj.lockGen !== expectedLockGen) {
    throw new Error(`原生 PQ 核心返回的 ${label}.lockGen 与当前锁定代次不匹配`);
  }
  if (!isNonNegativeSafeInt(obj.stageSeq) || obj.stageSeq < 1) {
    throw new Error(`原生 PQ 核心返回的 ${label}.stageSeq 非法`);
  }
  if (typeof obj.wasLegacyPlaintext !== "boolean") {
    throw new Error(`原生 PQ 核心返回的 ${label}.wasLegacyPlaintext 非法`);
  }
  const meta = validatePqPublicMeta(obj.meta, `${label}.meta`);
  return {
    kind: "native",
    handleId: obj.handleId,
    meta,
    lockGen: obj.lockGen,
    stageSeq: obj.stageSeq,
    rendererId,
    wasLegacyPlaintext: obj.wasLegacyPlaintext,
  };
}

function parsePqCommitResult(raw: unknown, expectedRev: number): { meta: PqPublicMeta; pqSessionRev: number } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("原生 PQ 核心返回了无效的会话提交响应");
  }
  const obj = raw as Record<string, unknown>;
  assertExactKeys(obj, ["meta", "pqSessionRev"], "commit");
  if (!isNonNegativeSafeInt(obj.pqSessionRev) || obj.pqSessionRev !== expectedRev + 1) {
    throw new Error("原生 PQ 核心返回的会话修订号未严格递增，已拒绝提交");
  }
  const meta = validatePqPublicMeta(obj.meta, "commit.meta");
  return { meta, pqSessionRev: obj.pqSessionRev };
}

function parsePqRotateStageResult(
  raw: unknown,
  rendererId: string,
  expectedLockGen: number,
): PqRotateStageOutput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("原生 PQ 核心返回了无效的封装钥轮换暂存响应");
  }
  const obj = raw as Record<string, unknown>;
  assertExactKeys(obj, ["pendingPqHandle", "handleId", "meta", "lockGen", "stageSeq"], "rotate_stage");
  const pqKeysRef = assertOpaquePendingPqHandle(obj.pendingPqHandle, "rotate_stage.pendingPqHandle");
  if (typeof obj.handleId !== "string" || !obj.handleId.startsWith("pq_s_") || obj.handleId.length <= 5) {
    throw new Error("原生 PQ 核心返回了非法的轮换暂存句柄");
  }
  if (!isNonNegativeSafeInt(obj.lockGen) || obj.lockGen !== expectedLockGen) {
    throw new Error("原生 PQ 核心返回的轮换暂存代次不匹配");
  }
  if (!isNonNegativeSafeInt(obj.stageSeq) || obj.stageSeq < 1) {
    throw new Error("原生 PQ 核心返回的轮换暂存顺序号非法");
  }
  const meta = validatePqPublicMeta(obj.meta, "rotate_stage.meta");
  return {
    pqKeysRef,
    meta,
    stagedHandle: {
      kind: "native",
      handleId: obj.handleId,
      meta,
      lockGen: obj.lockGen,
      stageSeq: obj.stageSeq,
      rendererId,
      wasLegacyPlaintext: false,
    },
  };
}

function decodeStrictBoundedB64(raw: unknown, label: string, maxBytes: number, allowEmpty = true): Uint8Array {
  if (typeof raw !== "string") {
    throw new Error(`原生 PQ 核心返回了非字符串的 ${label}`);
  }
  if (raw.length === 0) {
    if (allowEmpty) return new Uint8Array(0);
    throw new Error(`原生 PQ 核心返回的 ${label} 为空`);
  }
  const maxEncoded = Math.ceil(maxBytes / 3) * 4;
  if (raw.length > maxEncoded) {
    throw new Error(`原生 PQ 核心返回的 ${label} Base64 超出长度上限`);
  }
  const bytes = decodeStrictB64(raw);
  if (bytes.byteLength > maxBytes) {
    bytes.fill(0);
    throw new Error(`原生 PQ 核心返回的 ${label} 字节长度超出上限`);
  }
  return bytes;
}

function isStoredKeyringEncryptedStr(stored: string): boolean {
  if (!stored || stored.length > MAX_KEYRING_STORED_BYTES) return false;
  try {
    const parsed = JSON.parse(stored) as Record<string, unknown>;
    return Boolean(
      parsed && typeof parsed === "object" && !Array.isArray(parsed) && isSupportedKeyringEncAlg(parsed.enc),
    );
  } catch {
    return false;
  }
}

function validateEncryptedKeyringJson(raw: unknown, label: string): string {
  if (typeof raw !== "string" || raw.length === 0 || new TextEncoder().encode(raw).byteLength > MAX_KEYRING_STORED_BYTES) {
    throw new Error(`原生 PQ 核心返回了无效或超长的 ${label}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`原生 PQ 核心返回了非 JSON 的 ${label}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`原生 PQ 核心返回了非对象的 ${label}`);
  }
  const rec = parsed as Record<string, unknown>;
  assertNoSecretFieldsDeep(rec, label);
  if (
    !isSupportedKeyringEncAlg(rec.enc) ||
    typeof rec.salt !== "string" ||
    typeof rec.nonce !== "string" ||
    typeof rec.ct !== "string"
  ) {
    throw new Error(`原生 PQ 核心返回的 ${label} 未采用合法受保护密文格式`);
  }
  // P2-05: 校验加密密钥环的 KDF 版本、算法与成本边界（与 bundle.ts / pigeon-core 严格对齐）
  if (rec.enc === KEYRING_ENC_ALG_V2) {
    if (
      rec.v !== 2 ||
      rec.kdf !== "ARGON2ID" ||
      typeof rec.mKiB !== "number" ||
      !Number.isSafeInteger(rec.mKiB) ||
      rec.mKiB < 8_192 ||
      rec.mKiB > 262_144 ||
      typeof rec.t !== "number" ||
      !Number.isSafeInteger(rec.t) ||
      rec.t < 1 ||
      rec.t > 16 ||
      typeof rec.p !== "number" ||
      !Number.isSafeInteger(rec.p) ||
      rec.p < 1 ||
      rec.p > 4
    ) {
      throw new Error(`原生 PQ 核心返回的 ${label} Argon2id 参数超出安全边界`);
    }
  } else {
    if (rec.v !== undefined && rec.v !== 1) {
      throw new Error(`原生 PQ 核心返回的 ${label} 封装版本无效`);
    }
    if (rec.kdf !== undefined && rec.kdf !== "PBKDF2-SHA256") {
      throw new Error(`原生 PQ 核心返回的 ${label} 派生算法无效`);
    }
    if (
      rec.iters !== undefined &&
      (typeof rec.iters !== "number" ||
        !Number.isSafeInteger(rec.iters) ||
        rec.iters < 10_000 ||
        rec.iters > 1_000_000)
    ) {
      throw new Error(`原生 PQ 核心返回的 ${label} 迭代次数超出安全边界`);
    }
  }
  return raw;
}

export function pqPublicMetaFromKeyring(kr: PqKeyring): PqPublicMeta {
  const seenRetiring = new Set<string>();
  if (kr.kemRetiringList?.length) {
    for (const epoch of kr.kemRetiringList) {
      if (epoch?.pk) seenRetiring.add(epoch.pk);
    }
  }
  if (kr.kemRetiring?.pk) {
    seenRetiring.add(kr.kemRetiring.pk);
  }
  return {
    edPk: kr.edPk,
    mldsaPk: kr.mldsaPk,
    kemPk: kr.kem.pk,
    xPk: kr.kem.xPk,
    gen: kr.gen ?? 1,
    createdAt: kr.createdAt ?? 0,
    kemCreatedAt: kr.kem.createdAt ?? kr.createdAt ?? 0,
    earliestRetiringExpiryMs: earliestRetiringExpiryMs(kr),
    retiringCount: seenRetiring.size,
    pqAnchor: keyringIdentityAnchor(kr),
    pqFpr: keyringFingerprint(kr),
  };
}

function makeUniqueClientToken(prefix: string, seq: number): string {
  const buf = new Uint8Array(12);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < buf.length; i++) buf[i] = (seq * 31 + i * 17) & 0xff;
  }
  let hex = "";
  for (let i = 0; i < buf.length; i++) hex += buf[i].toString(16).padStart(2, "0");
  return `${prefix}_${seq}_${hex}`;
}

function mapNativeLocalError(err: unknown, isAttachment = false): Error {
  if (err instanceof LocalCryptoUnavailableError || err instanceof LocalAttachmentIntegrityError) {
    return err;
  }
  const msg = err instanceof Error ? err.message : String(err);
  if (/未解锁|已锁定|已变更|已失效|已释放|会话|尚未同步|代次|过期/.test(msg)) {
    return new LocalCryptoUnavailableError(msg);
  }
  if (isAttachment || /篡改|受损|认证失败|截断|降级|未加密|非法|不匹配|PGA|校验失败|Base64|UTF-8/.test(msg)) {
    return new LocalAttachmentIntegrityError(msg);
  }
  return err instanceof Error ? err : new Error(msg);
}

// ---------- 会话状态（严格与 pgp.ts 单一权威控制面同步） ----------

let unlockedPqNative = false;
let unlockedPqLockGen = -1;
let unlockedPqSessionRev = -1;
let activePqMeta: PqPublicMeta | null = null;

/** Web/PWA 专用内存密钥环与 localDek（原生模式恒为 null，绝不驻留 JS） */
let webActiveKeyring: PqKeyring | null = null;
let webActiveDek: Uint8Array | null = null;

/** 已显式丢弃的原生暂存句柄集合，防止在途调用在丢弃后交付结果 */
const discardedPqHandles = new Set<string>();
let pendingPqCommitPromise: Promise<void> = Promise.resolve();
let pqCommitCounter = 0;
let pqStageReqCounter = 0;

function clearLocalPqCache(): void {
  unlockedPqNative = false;
  unlockedPqLockGen = -1;
  unlockedPqSessionRev = -1;
  activePqMeta = null;
  discardedPqHandles.clear();
  zeroizeBytes(webActiveDek);
  webActiveDek = null;
  webActiveKeyring = null;
}

registerSessionSyncListener(() => {
  clearLocalPqCache();
});

export function isPqUnlocked(): boolean {
  if (hasNativeCoreBridge()) {
    const sync = getNativeSessionSyncState();
    return (
      !sync.unsyncedLock &&
      sync.rendererId !== null &&
      unlockedPqNative &&
      unlockedPqLockGen === sync.lockGen &&
      unlockedPqSessionRev === sync.pqSessionRev &&
      activePqMeta !== null
    );
  }
  return webActiveKeyring !== null && webActiveDek !== null && activePqMeta !== null;
}

export function getActivePqMeta(): PqPublicMeta | null {
  return isPqUnlocked() ? activePqMeta : null;
}

interface NativeActivePqSnap {
  rendererId: string;
  lockGen: number;
  pqSessionRev: number;
  startSeq: number;
}

async function requireNativeActivePq(): Promise<NativeActivePqSnap> {
  const sync0 = getNativeSessionSyncState();
  if (sync0.unsyncedLock) {
    throw new LocalCryptoUnavailableError("原生会话锁定尚未与后端同步，操作已拒绝");
  }
  const startSeq = sync0.lockSeq;
  const rid = sync0.rendererId;
  if (
    !rid ||
    !unlockedPqNative ||
    unlockedPqLockGen !== sync0.lockGen ||
    unlockedPqSessionRev !== sync0.pqSessionRev ||
    sync0.pqSessionRev < 1
  ) {
    throw new LocalCryptoUnavailableError("PQ 会话未解锁，请先输入口令解锁");
  }
  const lockGen = unlockedPqLockGen;
  const pqSessionRev = unlockedPqSessionRev;
  await awaitNativePendingLock();
  const sync1 = getNativeSessionSyncState();
  if (
    sync1.unsyncedLock ||
    sync1.lockSeq !== startSeq ||
    sync1.rendererId !== rid ||
    !unlockedPqNative ||
    unlockedPqLockGen !== lockGen ||
    unlockedPqSessionRev !== pqSessionRev ||
    sync1.lockGen !== lockGen ||
    sync1.pqSessionRev !== pqSessionRev
  ) {
    throw new LocalCryptoUnavailableError("PQ 会话已锁定或变更，请重新解锁");
  }
  return { rendererId: rid, lockGen, pqSessionRev, startSeq };
}

function assertNativeActivePqUnchanged(snap: NativeActivePqSnap): void {
  const sync = getNativeSessionSyncState();
  if (
    sync.unsyncedLock ||
    sync.lockSeq !== snap.startSeq ||
    sync.rendererId !== snap.rendererId ||
    !unlockedPqNative ||
    unlockedPqLockGen !== snap.lockGen ||
    unlockedPqSessionRev !== snap.pqSessionRev ||
    sync.lockGen !== snap.lockGen ||
    sync.pqSessionRev !== snap.pqSessionRev
  ) {
    throw new StaleUnlockSessionError("操作期间 PQ 会话已锁定或变更，结果已丢弃");
  }
}

interface NativeTargetSnap {
  rendererId: string;
  lockGen: number;
  pqSessionRev: number | null;
  handleId: string | null;
  startSeq: number;
}

async function requireNativeTarget(handle: LocalPqHandle | null | undefined): Promise<NativeTargetSnap> {
  if (!handle) {
    const active = await requireNativeActivePq();
    return {
      rendererId: active.rendererId,
      lockGen: active.lockGen,
      pqSessionRev: active.pqSessionRev,
      handleId: null,
      startSeq: active.startSeq,
    };
  }
  if (handle.kind !== "native") {
    throw new LocalCryptoUnavailableError("原生环境禁止使用非原生 PQ 句柄");
  }
  const sync0 = getNativeSessionSyncState();
  if (
    sync0.unsyncedLock ||
    sync0.rendererId !== handle.rendererId ||
    sync0.lockGen !== handle.lockGen ||
    discardedPqHandles.has(handle.handleId)
  ) {
    throw new LocalCryptoUnavailableError("PQ 暂存句柄已失效或已释放");
  }
  const startSeq = sync0.lockSeq;
  await awaitNativePendingLock();
  const sync1 = getNativeSessionSyncState();
  if (
    sync1.unsyncedLock ||
    sync1.lockSeq !== startSeq ||
    sync1.rendererId !== handle.rendererId ||
    sync1.lockGen !== handle.lockGen ||
    discardedPqHandles.has(handle.handleId)
  ) {
    throw new LocalCryptoUnavailableError("PQ 暂存句柄在等待期间已失效");
  }
  return {
    rendererId: handle.rendererId,
    lockGen: handle.lockGen,
    pqSessionRev: null,
    handleId: handle.handleId,
    startSeq,
  };
}

function assertNativeTargetUnchanged(snap: NativeTargetSnap): void {
  const sync = getNativeSessionSyncState();
  if (sync.unsyncedLock || sync.lockSeq !== snap.startSeq || sync.rendererId !== snap.rendererId || sync.lockGen !== snap.lockGen) {
    throw new StaleUnlockSessionError("操作期间会话已锁定或变更，结果已丢弃");
  }
  if (snap.handleId !== null) {
    if (discardedPqHandles.has(snap.handleId)) {
      throw new StaleUnlockSessionError("操作期间 PQ 暂存句柄已释放，结果已丢弃");
    }
    return;
  }
  if (
    !unlockedPqNative ||
    unlockedPqLockGen !== snap.lockGen ||
    unlockedPqSessionRev !== snap.pqSessionRev ||
    sync.pqSessionRev !== snap.pqSessionRev
  ) {
    throw new StaleUnlockSessionError("操作期间 PQ 活动会话已变更，结果已丢弃");
  }
}

function requireWebTarget(handle: LocalPqHandle | null | undefined): { keyring: PqKeyring; localDek: Uint8Array } {
  if (handle) {
    if (handle.kind !== "web" || handle.discarded) {
      throw new LocalCryptoUnavailableError("PQ 暂存句柄已失效或已释放");
    }
    const sync = getNativeSessionSyncState();
    if (handle.lockGen !== sync.lockGen) {
      throw new LocalCryptoUnavailableError("PQ 暂存句柄代次已过期");
    }
    return { keyring: handle.keyring, localDek: handle.localDek };
  }
  if (!webActiveKeyring || !webActiveDek) {
    throw new LocalCryptoUnavailableError("PQ 会话未解锁，请先输入口令解锁");
  }
  return { keyring: webActiveKeyring, localDek: webActiveDek };
}

// ---------- 1. 创建 / 重加密 / 校验 / 暂存解封 / 提交 / 轮换 / 备份导出 ----------

export async function createProtectedKeyring(passphrase: string, nowMs = Date.now()): Promise<PqCreateOutput> {
  if (hasNativeCoreBridge()) {
    const rid = await ensureNativeSessionReadyForPq();
    await awaitNativePendingLock();
    const sync0 = getNativeSessionSyncState();
    if (sync0.unsyncedLock || sync0.rendererId !== rid) {
      throw new StaleUnlockSessionError("会话已锁定或已重置，创建 PQ 密钥环已中止");
    }
    const lockGen = sync0.lockGen;
    const startSeq = sync0.lockSeq;
    const raw = await invoke<unknown>("core_pq_create_keyring", {
      rendererId: rid,
      lockGen,
      passphrase,
      nowMs,
    });
    const parsed = parsePqCreateResult(raw, "create_keyring");
    const sync1 = getNativeSessionSyncState();
    if (sync1.unsyncedLock || sync1.lockSeq !== startSeq || sync1.rendererId !== rid || sync1.lockGen !== lockGen) {
      void invoke("core_pq_discard_pending", { rendererId: rid, handle: parsed.pqKeysRef }).catch(() => {});
      throw new StaleUnlockSessionError("创建 PQ 密钥环期间会话已锁定，待提交句柄已释放");
    }
    return parsed;
  }
  const kr = createKeyring();
  const pqKeysRef = await protectKeyringWebCrypto(kr, passphrase);
  return { pqKeysRef, meta: pqPublicMetaFromKeyring(kr) };
}

export async function discardPendingPqKey(pqKeysRef: string | null | undefined): Promise<void> {
  if (!pqKeysRef || !hasNativeCoreBridge() || !pqKeysRef.startsWith(PENDING_PQ_HANDLE_PREFIX)) return;
  const sync = getNativeSessionSyncState();
  if (!sync.rendererId) return;
  try {
    await invoke("core_pq_discard_pending", { rendererId: sync.rendererId, handle: pqKeysRef });
  } catch {
    // 幂等清理，忽略已因锁屏或重置自动释放的句柄
  }
}

export async function verifyPqPassphraseLocal(pqRef: string, passphrase: string): Promise<void> {
  if (hasNativeCoreBridge()) {
    const rid = await ensureNativeSessionReadyForPq();
    await awaitNativePendingLock();
    const sync0 = getNativeSessionSyncState();
    if (sync0.unsyncedLock || sync0.rendererId !== rid) {
      throw new StaleUnlockSessionError("会话已锁定或重置，已中止 PQ 口令校验");
    }
    const lockGen = sync0.lockGen;
    const startSeq = sync0.lockSeq;
    const raw = await invoke<unknown>("core_pq_verify_passphrase", {
      rendererId: rid,
      lockGen,
      pqRef,
      passphrase,
    });
    parseNativePqUnlockOutcome(
      raw,
      (v) => {
        if (v !== null) {
          throw new Error("原生 PQ 核心返回了非空的口令校验成功载荷");
        }
      },
      "verify_passphrase",
    );
    const sync1 = getNativeSessionSyncState();
    if (sync1.unsyncedLock || sync1.lockSeq !== startSeq || sync1.rendererId !== rid || sync1.lockGen !== lockGen) {
      throw new StaleUnlockSessionError("PQ 口令校验期间会话已变更");
    }
    return;
  }
  await unprotectKeyringWebCrypto(pqRef, passphrase);
}

export async function reprotectPqKeyring(
  pqRef: string,
  oldPass: string,
  newPass: string,
): Promise<PqCreateOutput> {
  if (hasNativeCoreBridge()) {
    const rid = await ensureNativeSessionReadyForPq();
    await awaitNativePendingLock();
    const sync0 = getNativeSessionSyncState();
    if (sync0.unsyncedLock || sync0.rendererId !== rid) {
      throw new StaleUnlockSessionError("会话已锁定或重置，已中止 PQ 密钥环重加密");
    }
    const lockGen = sync0.lockGen;
    const startSeq = sync0.lockSeq;
    const raw = await invoke<unknown>("core_pq_reprotect", {
      rendererId: rid,
      lockGen,
      pqRef,
      oldPass,
      newPass,
    });
    const parsed = parseNativePqUnlockOutcome(raw, (v) => parsePqCreateResult(v, "reprotect"), "reprotect");
    const sync1 = getNativeSessionSyncState();
    if (sync1.unsyncedLock || sync1.lockSeq !== startSeq || sync1.rendererId !== rid || sync1.lockGen !== lockGen) {
      void invoke("core_pq_discard_pending", { rendererId: rid, handle: parsed.pqKeysRef }).catch(() => {});
      throw new StaleUnlockSessionError("重加密 PQ 密钥环期间会话已锁定，待提交句柄已释放");
    }
    return parsed;
  }
  const kr = await unprotectKeyringWebCrypto(pqRef, oldPass);
  const pqKeysRef = await protectKeyringWebCrypto(kr, newPass);
  return { pqKeysRef, meta: pqPublicMetaFromKeyring(kr) };
}

export async function stageUnprotectPqKeyring(pqRef: string, passphrase: string): Promise<LocalPqHandle> {
  if (hasNativeCoreBridge()) {
    const rid = await ensureNativeSessionReadyForPq();
    await awaitNativePendingLock();
    const sync0 = getNativeSessionSyncState();
    if (sync0.unsyncedLock || sync0.rendererId !== rid) {
      throw new StaleUnlockSessionError("会话已锁定或重置，已中止 PQ 暂存解封");
    }
    const lockGen = sync0.lockGen;
    const startSeq = sync0.lockSeq;
    pqStageReqCounter += 1;
    const requestId = makeUniqueClientToken("pq_req", pqStageReqCounter);

    let handle: Extract<LocalPqHandle, { kind: "native" }>;
    try {
      const raw = await invoke<unknown>("core_pq_stage_unprotect", {
        rendererId: rid,
        lockGen,
        requestId,
        pqRef,
        passphrase,
      });
      handle = parseNativePqUnlockOutcome(
        raw,
        (v) => parsePqStageResult(v, rid, lockGen, "stage_unprotect"),
        "stage_unprotect",
      );
    } catch (err) {
      if (!(err instanceof KeyringPassphraseError) && !(err instanceof KeyringCorruptedError)) {
        void invoke("core_pq_cancel_stage_request", {
          rendererId: rid,
          requestId,
          lockGen,
        }).catch(() => {});
      }
      throw err;
    }

    const sync1 = getNativeSessionSyncState();
    if (sync1.unsyncedLock || sync1.lockSeq !== startSeq || sync1.rendererId !== rid || sync1.lockGen !== lockGen) {
      discardedPqHandles.add(handle.handleId);
      void invoke("core_pq_discard_staged", { rendererId: rid, handleId: handle.handleId }).catch(() => {});
      throw new StaleUnlockSessionError("PQ 密钥环解封期间会话已锁定或变更，暂存句柄已释放");
    }
    return handle;
  }

  const sync0 = getNativeSessionSyncState();
  const startSeq = sync0.lockSeq;
  const lockGen = sync0.lockGen;
  const wasLegacyPlaintext = !isStoredKeyringEncryptedStr(pqRef);
  const kr = await unprotectKeyringWebCrypto(pqRef, passphrase);
  const dek = deriveLocalDek(kr);
  const sync1 = getNativeSessionSyncState();
  if (sync1.lockSeq !== startSeq || sync1.lockGen !== lockGen) {
    zeroizeBytes(dek);
    throw new StaleUnlockSessionError("PQ 密钥环解封期间会话已锁定");
  }
  return {
    kind: "web",
    keyring: kr,
    localDek: dek,
    meta: pqPublicMetaFromKeyring(kr),
    lockGen,
    wasLegacyPlaintext,
    discarded: false,
  };
}

export async function discardLocalPqHandle(handle: LocalPqHandle | null | undefined): Promise<void> {
  if (!handle) return;
  if (handle.kind === "web") {
    handle.discarded = true;
    zeroizeBytes(handle.localDek);
    return;
  }
  discardedPqHandles.add(handle.handleId);
  if (!hasNativeCoreBridge()) return;
  try {
    await invoke("core_pq_discard_staged", {
      rendererId: handle.rendererId,
      handleId: handle.handleId,
    });
  } catch {
    // 幂等清理
  }
}

export async function commitUnlockedPqKeyring(handle: LocalPqHandle): Promise<PqPublicMeta> {
  if (handle.kind === "web") {
    if (handle.discarded) {
      throw new StaleUnlockSessionError("PQ 暂存句柄已释放，无法提交");
    }
    const sync = getNativeSessionSyncState();
    if (handle.lockGen !== sync.lockGen) {
      handle.discarded = true;
      zeroizeBytes(handle.localDek);
      throw new StaleUnlockSessionError("PQ 暂存句柄锁定代次已过期，已拒绝提交");
    }
    const prevDek = webActiveDek;
    webActiveKeyring = handle.keyring;
    webActiveDek = new Uint8Array(handle.localDek);
    activePqMeta = handle.meta;
    handle.discarded = true;
    zeroizeBytes(handle.localDek);
    zeroizeBytes(prevDek);
    return handle.meta;
  }

  if (!hasNativeCoreBridge()) {
    throw new Error("当前环境缺少原生 PQ 桥接，无法提交原生 PQ 句柄");
  }

  let resultMeta!: PqPublicMeta;
  const task = pendingPqCommitPromise.then(async () => {
    await awaitNativePendingLock();
    const sync0 = getNativeSessionSyncState();
    if (
      sync0.unsyncedLock ||
      sync0.rendererId !== handle.rendererId ||
      sync0.lockGen !== handle.lockGen ||
      sync0.pqSessionRev < 1 ||
      discardedPqHandles.has(handle.handleId)
    ) {
      throw new StaleUnlockSessionError("提交前 PQ 会话已锁定、变更或句柄已释放");
    }
    const startSeq = sync0.lockSeq;
    const expectedPqSessionRev = sync0.pqSessionRev;
    pqCommitCounter += 1;
    const commitToken = makeUniqueClientToken("pq_cmt", pqCommitCounter);

    let committed: { meta: PqPublicMeta; pqSessionRev: number };
    try {
      const raw = await invoke<unknown>("core_pq_commit_staged", {
        rendererId: handle.rendererId,
        handleId: handle.handleId,
        lockGen: handle.lockGen,
        expectedPqSessionRev,
        commitToken,
      });
      committed = parsePqCommitResult(raw, expectedPqSessionRev);
    } catch (err) {
      // 定向撤销，防止丢失响应导致后端静默提交活动会话
      try {
        const revAfter = await invoke<unknown>("core_pq_revoke_commit_or_staged", {
          rendererId: handle.rendererId,
          handleId: handle.handleId,
          commitToken,
          lockGen: handle.lockGen,
        });
        if (!isNonNegativeSafeInt(revAfter)) throw new Error("定向撤销返回了无效的 PQ 会话修订号");
        updateClientPqSessionRev(revAfter);
      } catch {
        markNativeSessionUnsyncedForRenderer(handle.rendererId);
      }
      throw err;
    }

    const sync1 = getNativeSessionSyncState();
    if (
      sync1.unsyncedLock ||
      sync1.lockSeq !== startSeq ||
      sync1.rendererId !== handle.rendererId ||
      sync1.lockGen !== handle.lockGen
    ) {
      try {
        const revAfter = await invoke<unknown>("core_pq_revoke_commit_or_staged", {
          rendererId: handle.rendererId,
          handleId: handle.handleId,
          commitToken,
          lockGen: handle.lockGen,
        });
        if (!isNonNegativeSafeInt(revAfter)) throw new Error("定向撤销返回了无效的 PQ 会话修订号");
        updateClientPqSessionRev(revAfter);
      } catch {
        markNativeSessionUnsyncedForRenderer(handle.rendererId);
      }
      throw new StaleUnlockSessionError("PQ 会话提交期间发生锁定或重载，已定向撤销");
    }

    updateClientPqSessionRev(committed.pqSessionRev);
    unlockedPqNative = true;
    unlockedPqLockGen = handle.lockGen;
    unlockedPqSessionRev = committed.pqSessionRev;
    activePqMeta = committed.meta;
    resultMeta = committed.meta;
  });

  pendingPqCommitPromise = task.then(
    () => undefined,
    () => undefined,
  );
  await task;
  return resultMeta;
}

export async function stageRotateKem(
  passphrase: string,
  graceDays = 14,
  nowMs = Date.now(),
): Promise<PqRotateStageOutput> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    pqStageReqCounter += 1;
    const requestId = makeUniqueClientToken("pq_rot", pqStageReqCounter);
    let parsed: PqRotateStageOutput;
    try {
      const raw = await invoke<unknown>("core_pq_stage_rotate_kem", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        requestId,
        passphrase,
        graceDays,
        nowMs,
      });
      parsed = parsePqRotateStageResult(raw, snap.rendererId, snap.lockGen);
    } catch (err) {
      void invoke("core_pq_cancel_stage_request", {
        rendererId: snap.rendererId,
        requestId,
        lockGen: snap.lockGen,
      }).catch(() => {});
      throw err;
    }
    try {
      assertNativeActivePqUnchanged(snap);
    } catch (err) {
      void discardPendingPqKey(parsed.pqKeysRef);
      void discardLocalPqHandle(parsed.stagedHandle);
      throw err;
    }
    return parsed;
  }

  const { keyring, localDek } = requireWebTarget(null);
  const startSeq = getNativeSessionSyncState().lockSeq;
  const lockGen = getNativeSessionSyncState().lockGen;
  const rotated = rotateKeyring(keyring, graceDays, nowMs);
  const pqKeysRef = await protectKeyringWebCrypto(rotated, passphrase);
  const sync1 = getNativeSessionSyncState();
  if (sync1.lockSeq !== startSeq || sync1.lockGen !== lockGen || !webActiveKeyring) {
    throw new StaleUnlockSessionError("封装钥轮换期间会话已锁定");
  }
  const meta = pqPublicMetaFromKeyring(rotated);
  return {
    pqKeysRef,
    meta,
    stagedHandle: {
      kind: "web",
      keyring: rotated,
      localDek: new Uint8Array(localDek),
      meta,
      lockGen,
      wasLegacyPlaintext: false,
      discarded: false,
    },
  };
}

export async function stagePruneRetiringKem(
  passphrase: string,
  nowMs = Date.now(),
): Promise<PqRotateStageOutput | null> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    pqStageReqCounter += 1;
    const requestId = makeUniqueClientToken("pq_prune", pqStageReqCounter);
    let parsed: PqRotateStageOutput | null = null;
    try {
      const raw = await invoke<unknown>("core_pq_stage_prune_retiring_kem", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        requestId,
        passphrase,
        nowMs,
      });
      if (raw === null || raw === undefined) {
        assertNativeActivePqUnchanged(snap);
        return null;
      }
      parsed = parsePqRotateStageResult(raw, snap.rendererId, snap.lockGen);
    } catch (err) {
      void invoke("core_pq_cancel_stage_request", {
        rendererId: snap.rendererId,
        requestId,
        lockGen: snap.lockGen,
      }).catch(() => {});
      throw err;
    }
    try {
      assertNativeActivePqUnchanged(snap);
    } catch (err) {
      void discardPendingPqKey(parsed.pqKeysRef);
      void discardLocalPqHandle(parsed.stagedHandle);
      throw err;
    }
    return parsed;
  }

  const { keyring, localDek } = requireWebTarget(null);
  const startSeq = getNativeSessionSyncState().lockSeq;
  const lockGen = getNativeSessionSyncState().lockGen;
  const pruned = pruneExpiredRetiringEpochs(keyring, nowMs);
  if (!pruned) return null;
  const pqKeysRef = await protectKeyringWebCrypto(pruned, passphrase);
  const sync1 = getNativeSessionSyncState();
  if (sync1.lockSeq !== startSeq || sync1.lockGen !== lockGen || !webActiveKeyring) {
    throw new StaleUnlockSessionError("清理过期封装钥期间会话已锁定");
  }
  const meta = pqPublicMetaFromKeyring(pruned);
  return {
    pqKeysRef,
    meta,
    stagedHandle: {
      kind: "web",
      keyring: pruned,
      localDek: new Uint8Array(localDek),
      meta,
      lockGen,
      wasLegacyPlaintext: false,
      discarded: false,
    },
  };
}

export async function exportProtectedKeyring(backupPassphrase: string, nowMs = Date.now()): Promise<string> {
  if ([...backupPassphrase].length < 6) {
    throw new Error("请为完整身份备份设置至少 6 位加密口令");
  }
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    const raw = await invoke<unknown>("core_pq_export_protected_keyring", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      backupPassphrase,
      nowMs,
    });
    const validated = validateEncryptedKeyringJson(raw, "export_protected_keyring");
    assertNativeActivePqUnchanged(snap);
    return validated;
  }
  const { keyring } = requireWebTarget(null);
  const scrubbed = pruneExpiredRetiringEpochs(keyring, nowMs) ?? keyring;
  return protectKeyringWebCrypto(scrubbed, backupPassphrase);
}

// ---------- 2. Bundle v2 / Cert / Revocation / PigeonSeal v2 ----------

export async function buildBundleWithSession(
  handle: LocalPqHandle | null | undefined,
  req: BuildBundleSessionRequest,
): Promise<BundleV2> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    const raw = await invoke<unknown>("core_pq_build_bundle", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      handleId: snap.handleId,
      req: {
        pgpPublic: req.pgpPublic,
        pgpFpr: req.pgpFpr ?? null,
        pgpSig: req.pgpSig ?? null,
        gen: req.gen ?? null,
        certs: req.certs ?? [],
        revocations: req.revocations ?? [],
      },
    });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 PQ 核心返回了无效的 Bundle v2 对象");
    }
    assertNoSecretFieldsDeep(raw, "build_bundle");
    assertNativeTargetUnchanged(snap);
    return raw as BundleV2;
  }
  const { keyring } = requireWebTarget(handle);
  return buildBundle({
    pgpPublic: req.pgpPublic,
    pgpFpr: req.pgpFpr ?? undefined,
    pgpSig: req.pgpSig ?? undefined,
    gen: req.gen,
    keyring,
    certs: req.certs,
    revocations: req.revocations,
  });
}

export async function signCertWithActive(req: SignCertSessionRequest): Promise<Cert> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    const raw = await invoke<unknown>("core_pq_sign_cert", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      req: {
        issuerFpr: req.issuerFpr,
        org: req.org,
        subject: req.subject,
        subjectPq: req.subjectPq,
        role: req.role,
        days: req.days ?? null,
        nowMs: req.nowMs ?? Date.now(),
      },
    });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 PQ 核心返回了无效的组织证书对象");
    }
    assertNoSecretFieldsDeep(raw, "sign_cert");
    assertNativeActivePqUnchanged(snap);
    return raw as Cert;
  }
  const { keyring } = requireWebTarget(null);
  return issueCert(
    {
      keys: { edSk: unb64(keyring.edSk), pqSk: unb64(keyring.mldsaSk) },
      issuerFpr: req.issuerFpr,
    },
    {
      org: req.org,
      subject: req.subject,
      subjectPq: req.subjectPq,
      role: req.role,
      days: req.days,
    },
  );
}

export async function signRevocationWithActive(
  issuerFpr: string,
  subject: string,
  reason: string,
  nowMs = Date.now(),
): Promise<Revocation> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    const raw = await invoke<unknown>("core_pq_sign_revocation", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      issuerFpr,
      subject,
      reason,
      nowMs,
    });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 PQ 核心返回了无效的吊销声明对象");
    }
    assertNoSecretFieldsDeep(raw, "sign_revocation");
    assertNativeActivePqUnchanged(snap);
    return raw as Revocation;
  }
  const { keyring } = requireWebTarget(null);
  return issueRevocation(
    {
      keys: { edSk: unb64(keyring.edSk), pqSk: unb64(keyring.mldsaSk) },
      issuerFpr,
    },
    { subject, reason },
  );
}

export async function sealV2WithActive(
  text: string,
  senderFpr: string,
  recipients: SealRecipientInput[],
  opts?: { bundle?: BundleV2; ctx?: SealContext; nowMs?: number; padBucket?: boolean },
): Promise<SealV2> {
  if (opts?.nowMs !== undefined && (typeof opts.nowMs !== "number" || !Number.isSafeInteger(opts.nowMs) || opts.nowMs <= 0)) {
    throw new Error("无效的时间戳参数 nowMs（必须为正安全整数）");
  }
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    const raw = await invoke<unknown>("core_pq_seal_v2", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      text,
      senderFpr,
      recipients: recipients.map((r) => ({ fpr: r.fpr, bundle: r.bundle })),
      bundle: opts?.bundle ?? null,
      ctx: opts?.ctx ?? null,
      nowMs: opts?.nowMs ?? Date.now(),
      padBucket: Boolean(opts?.padBucket),
    });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 PQ 核心返回了无效的 PigeonSeal v2 封包");
    }
    assertNoSecretFieldsDeep(raw, "seal_v2");
    assertNativeActivePqUnchanged(snap);
    return raw as SealV2;
  }
  const { keyring } = requireWebTarget(null);
  return sealV2(
    text,
    { fpr: senderFpr, keyring },
    recipients,
    { bundle: opts?.bundle, ctx: opts?.ctx, nowMs: opts?.nowMs, padBucket: opts?.padBucket },
  );
}

function isSealContext(value: unknown): value is SealContext | null {
  if (value === null) return true;
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.entries(value).every(([key, field]) =>
    key === "recipients"
      ? Array.isArray(field) && field.every((item) => typeof item === "string")
      : (key === "roomId" || key === "msgId") && typeof field === "string",
  );
}

export async function openSealV2WithActive(
  seal: SealV2,
  myFpr: string,
  sender: { edPk: string; mldsaPk: string },
  opts?: OpenSealOptions,
): Promise<SealOpenResult> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActivePq();
    const raw = await invoke<unknown>("core_pq_open_seal_v2", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      pqSessionRev: snap.pqSessionRev,
      seal,
      myFpr,
      senderEdPk: sender.edPk,
      senderMldsaPk: sender.mldsaPk,
      opts: {
        nowMs: opts?.now ?? Date.now(),
        expectedFrom: opts?.expectedFrom ?? null,
        expectedRoomId: opts?.expectedRoomId ?? null,
        expectedMsgId: opts?.expectedMsgId ?? null,
        currentSenderBundleGen: opts?.currentSenderBundleGen ?? null,
        requireRecipients: Boolean(opts?.requireRecipients),
      },
    });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 PQ 核心返回了无效的 PigeonSeal v2 解封结果");
    }
    const obj = raw as Record<string, unknown>;
    assertExactKeys(
      obj,
      ["text", "ts", "sigOk", "viaRetiringKey", "bundleUpdated", "sbAuthentic", "contextOk", "ctx"],
      "open_seal_v2",
    );
    if (
      typeof obj.text !== "string" ||
      typeof obj.ts !== "number" || !Number.isSafeInteger(obj.ts) ||
      !isSealContext(obj.ctx) ||
      typeof obj.sigOk !== "boolean" ||
      typeof obj.viaRetiringKey !== "boolean" ||
      typeof obj.bundleUpdated !== "boolean" ||
      typeof obj.sbAuthentic !== "boolean" ||
      typeof obj.contextOk !== "boolean"
    ) {
      throw new Error("原生 PQ 核心返回了损坏的 PigeonSeal v2 解封字段");
    }
    assertNoSecretFieldsDeep(obj, "open_seal_v2");
    assertNativeActivePqUnchanged(snap);
    return {
      text: obj.text,
      ts: obj.ts,
      sigOk: obj.sigOk,
      viaRetiringKey: obj.viaRetiringKey,
      bundleUpdated: obj.bundleUpdated,
      sbAuthentic: obj.sbAuthentic,
      contextOk: obj.contextOk,
      ctx: obj.ctx,
    };
  }
  const { keyring } = requireWebTarget(null);
  return openSealV2(seal, { fpr: myFpr, keyring }, sender, opts);
}

// ---------- 3. LocalCrypto 字符串 / 批量 / PGA2 附件分片 ----------

export async function encryptLocalStringWithSession(
  handle: LocalPqHandle | null | undefined,
  plain: string,
  aadScope = "text",
): Promise<string> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_encrypt_string", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        plain,
        aadScope,
      });
      if (typeof raw !== "string" || raw.length === 0) {
        throw new Error("原生本地加密返回了空结果");
      }
      assertNativeTargetUnchanged(snap);
      return raw;
    } catch (err) {
      throw mapNativeLocalError(err, false);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return encryptLocalString(localDek, plain, aadScope);
}

export async function decryptLocalStringWithSession(
  handle: LocalPqHandle | null | undefined,
  stored: string,
  aadScope = "text",
  opts?: { allowLegacyPlaintext?: boolean },
): Promise<string> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_decrypt_string", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        stored,
        aadScope,
        allowLegacyPlaintext: opts?.allowLegacyPlaintext ?? false,
      });
      if (typeof raw !== "string") {
        throw new Error("原生本地解密返回了非字符串结果");
      }
      assertNativeTargetUnchanged(snap);
      return raw;
    } catch (err) {
      throw mapNativeLocalError(err, false);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return decryptLocalString(localDek, stored, aadScope, opts);
}

export async function encryptLocalStringsBatchWithSession(
  handle: LocalPqHandle | null | undefined,
  items: LocalEncryptBatchItem[],
): Promise<string[]> {
  if (items.length === 0) return [];
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_encrypt_strings_batch", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        items: items.map((it) => ({ plain: it.plain, aadScope: it.aadScope })),
      });
      if (!Array.isArray(raw) || raw.length !== items.length || !raw.every((x) => typeof x === "string")) {
        throw new Error("原生本地批量加密返回了无效结果");
      }
      assertNativeTargetUnchanged(snap);
      return raw as string[];
    } catch (err) {
      throw mapNativeLocalError(err, false);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return items.map((it) => encryptLocalString(localDek, it.plain, it.aadScope));
}

export async function decryptLocalStringsBatchWithSession(
  handle: LocalPqHandle | null | undefined,
  items: LocalDecryptBatchItem[],
): Promise<string[]> {
  if (items.length === 0) return [];
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_decrypt_strings_batch", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        items: items.map((it) => ({
          stored: it.stored,
          aadScope: it.aadScope,
          allowLegacyPlaintext: it.allowLegacyPlaintext ?? false,
        })),
      });
      if (!Array.isArray(raw) || raw.length !== items.length || !raw.every((x) => typeof x === "string")) {
        throw new Error("原生本地批量解密返回了无效结果");
      }
      assertNativeTargetUnchanged(snap);
      return raw as string[];
    } catch (err) {
      throw mapNativeLocalError(err, false);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return items.map((it) =>
    decryptLocalString(localDek, it.stored, it.aadScope, {
      allowLegacyPlaintext: it.allowLegacyPlaintext ?? false,
    }),
  );
}

export async function encryptLocalAttachmentChunkWithSession(
  handle: LocalPqHandle | null | undefined,
  storageId: string,
  chunkIdx: number,
  plainBytes: Uint8Array,
  totalChunks: number,
): Promise<Uint8Array> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_encrypt_attachment_chunk", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        storageId,
        chunkIdx,
        plainB64: plainBytes.byteLength === 0 ? "" : b64(plainBytes),
        totalChunks,
      });
      const frame = decodeStrictBoundedB64(raw, "encrypt_attachment_chunk", MAX_LOCAL_CHUNK_BYTES, false);
      try {
        assertNativeTargetUnchanged(snap);
      } catch (err) {
        frame.fill(0);
        throw err;
      }
      return frame;
    } catch (err) {
      throw mapNativeLocalError(err, true);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return encryptLocalAttachmentChunk(localDek, storageId, chunkIdx, plainBytes, totalChunks);
}

export async function decryptLocalAttachmentChunkWithSession(
  handle: LocalPqHandle | null | undefined,
  storageId: string,
  chunkIdx: number,
  storedBytes: Uint8Array,
  opts?: DecryptChunkOptions,
): Promise<DecryptedChunkMeta> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeTarget(handle);
    try {
      const raw = await invoke<unknown>("core_local_decrypt_attachment_chunk", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        pqSessionRev: snap.pqSessionRev,
        handleId: snap.handleId,
        storageId,
        chunkIdx,
        storedB64: storedBytes.byteLength === 0 ? "" : b64(storedBytes),
        requireEncrypted: opts?.requireEncrypted ?? false,
        expectedTotalChunks: opts?.expectedTotalChunks ?? null,
      });
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new LocalAttachmentIntegrityError("原生附件分片解密返回了无效结构");
      }
      const obj = raw as Record<string, unknown>;
      assertExactKeys(obj, ["plainB64", "format", "isFinal", "totalChunks"], "decrypt_attachment_chunk");
      if (obj.format !== "pga2" && obj.format !== "pga1" && obj.format !== "plain") {
        throw new LocalAttachmentIntegrityError("原生附件分片解密返回了非法格式标识");
      }
      if (typeof obj.isFinal !== "boolean") {
        throw new LocalAttachmentIntegrityError("原生附件分片解密返回了非法终帧标志");
      }
      if (!isNonNegativeSafeInt(obj.totalChunks)) {
        throw new LocalAttachmentIntegrityError("原生附件分片解密返回了非法总片数");
      }
      const plain = decodeStrictBoundedB64(obj.plainB64, "decrypt_attachment_chunk.plainB64", MAX_LOCAL_CHUNK_BYTES, true);
      try {
        assertNativeTargetUnchanged(snap);
      } catch (err) {
        plain.fill(0);
        throw err;
      }
      return {
        plain,
        format: obj.format as LocalAttachmentFormat,
        isFinal: obj.isFinal,
        totalChunks: obj.totalChunks,
      };
    } catch (err) {
      throw mapNativeLocalError(err, true);
    }
  }
  const { localDek } = requireWebTarget(handle);
  return decryptLocalAttachmentChunkDetailed(localDek, storageId, chunkIdx, storedBytes, opts);
}
