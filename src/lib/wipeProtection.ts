// 本地数据保护与抹除口令校验模块（PBKDF2-SHA256 310,000 次迭代 + 常量时间比对，不存明文）
// 在 Tauri 桌面/移动端优先走纯 Rust `pigeon-core` 原生后台线程执行，在 Web/PWA/Vitest 无缝回退至 WebCrypto。
// 序列化验证器策略与 `pigeon-core/src/kdf.rs` 严格统一：UTF-8 <= 4096 字节、精确整数迭代次数、规范填充无空白 Base64，
// 且返回区分 match / mismatch / absent / corrupted 的结构化结果，绝不将损坏或异常回执静默归并为口令不匹配。
import { invoke } from "@tauri-apps/api/core";
import { b64, unb64 } from "./bundle";
import { randomSeed } from "./pq";

const textEncoder = new TextEncoder();

function hasNativeCoreBridge(): boolean {
  if (typeof window === "undefined") return false;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
  return typeof internals?.invoke === "function";
}

export const WIPE_VERIFIER_KEY = "wipe_pass_verifier_v1";
export const PRIMARY_PASSPHRASE_VERIFIER_KEY = "primary_pass_verifier_v1";
export const FAILED_WIPE_LIMIT_KEY = "failed_wipe_limit";
export const FAILED_UNLOCK_COUNT_KEY = "failed_unlock_count";
export const DEFAULT_FAILED_WIPE_LIMIT = 10;
export const ALLOWED_FAILED_WIPE_LIMITS = [0, 3, 5, 10, 15, 20] as const;

export const MIN_WIPE_PBKDF2_ITERS = 10_000;
export const MAX_WIPE_PBKDF2_ITERS = 1_000_000;
export const MAX_VERIFIER_JSON_BYTES = 4096;
const DEFAULT_PBKDF2_ITERS = 310_000;

export interface WipeVerifierRecord {
  v: 1;
  alg?: "PBKDF2-SHA256";
  iters: number;
  saltB64: string;
  hashB64: string;
}

export type WipeVerifierInspection =
  | { state: "absent" }
  | { state: "valid"; record: WipeVerifierRecord; salt: Uint8Array; expectedHash: Uint8Array }
  | { state: "corrupted"; reason: string };

/** 结构化口令校验结果：严格区分命中、不匹配、缺失与损坏（与 pigeon-core::kdf::PassphraseVerifyOutcome 同构） */
export type PassphraseVerifyOutcome =
  | { status: "match" }
  | { status: "mismatch" }
  | { status: "absent" }
  | { status: "corrupted"; reason: string };

/** 严格规范标准 Base64 解码：拒绝空白字符、缺失填充、非法字符及非零尾部填充位，与 Rust base64::STANDARD 对齐 */
function decodeStrictBase64(raw: string): Uint8Array | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return null;
  try {
    const bytes = unb64(raw);
    if (b64(bytes) !== raw) return null;
    return bytes;
  } catch {
    return null;
  }
}

/** 严格解析原生 IPC 返回的 PassphraseVerifyOutcome；任何非预期形态 fail-closed 抛错，绝不静默转为 false/mismatch */
function parseNativeVerifyOutcome(raw: unknown): PassphraseVerifyOutcome {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("原生 KDF 返回了无效的校验结果格式");
  }
  const obj = raw as Record<string, unknown>;
  if (Object.keys(obj).length !== (obj.status === "corrupted" ? 2 : 1)) {
    throw new Error("原生 KDF 返回了包含未知字段的校验状态");
  }
  if (obj.status === "match") return { status: "match" };
  if (obj.status === "mismatch") return { status: "mismatch" };
  if (obj.status === "absent") return { status: "absent" };
  if (obj.status === "corrupted" && typeof obj.reason === "string" && obj.reason.length > 0) {
    return { status: "corrupted", reason: obj.reason };
  }
  throw new Error("原生 KDF 返回了未知或损坏的校验状态");
}

async function deriveVerifierBytes(passphrase: string, salt: Uint8Array, iters: number): Promise<Uint8Array> {
  const raw = textEncoder.encode(passphrase);
  const km = await crypto.subtle.importKey("raw", raw as unknown as ArrayBuffer, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as unknown as ArrayBuffer, iterations: iters },
    km,
    256,
  );
  return new Uint8Array(bits);
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** 将备用抹除口令哈希为不可逆校验摘要 JSON */
export async function createWipeVerifier(passphrase: string, iters = DEFAULT_PBKDF2_ITERS): Promise<string> {
  if (!passphrase || passphrase.length < 6) {
    throw new Error("备用抹除口令至少需要 6 位字符");
  }
  if (!Number.isInteger(iters) || iters < MIN_WIPE_PBKDF2_ITERS || iters > MAX_WIPE_PBKDF2_ITERS) {
    throw new Error("KDF 迭代次数超出安全边界");
  }
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_create_wipe_verifier", { passphrase, iters });
    if (typeof raw !== "string") {
      throw new Error("原生 KDF 返回了无效的验证器记录");
    }
    const inspected = inspectWipeVerifier(raw);
    if (inspected.state !== "valid" || inspected.record.iters !== iters) {
      throw new Error("原生 KDF 返回了无效或迭代成本不匹配的验证器记录");
    }
    return raw;
  }
  const salt = randomSeed(16);
  const hash = await deriveVerifierBytes(passphrase, salt, iters);
  const record: WipeVerifierRecord = {
    v: 1,
    alg: "PBKDF2-SHA256",
    iters,
    saltB64: b64(salt),
    hashB64: b64(hash),
  };
  return JSON.stringify(record);
}

/** 严格检查口令验证器的 UTF-8 字节上限、版本、算法、KDF 成本边界与规范 Base64 盐/摘要长度（与 Rust kdf.rs 完全一致） */
export function inspectWipeVerifier(raw: string | null | undefined): WipeVerifierInspection {
  if (!raw || !raw.trim()) return { state: "absent" };
  if (textEncoder.encode(raw).byteLength > MAX_VERIFIER_JSON_BYTES) {
    return { state: "corrupted", reason: "验证器数据异常过大" };
  }
  let obj: Partial<WipeVerifierRecord>;
  try {
    obj = JSON.parse(raw) as Partial<WipeVerifierRecord>;
  } catch {
    return { state: "corrupted", reason: "验证器 JSON 损坏" };
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { state: "corrupted", reason: "验证器结构无效" };
  }
  if (obj.v !== 1) {
    return { state: "corrupted", reason: "不支持的验证器版本" };
  }
  if (obj.alg !== undefined && obj.alg !== "PBKDF2-SHA256") {
    return { state: "corrupted", reason: "不支持的验证器算法" };
  }
  if (
    typeof obj.iters !== "number" ||
    !Number.isInteger(obj.iters) ||
    obj.iters < MIN_WIPE_PBKDF2_ITERS ||
    obj.iters > MAX_WIPE_PBKDF2_ITERS
  ) {
    return { state: "corrupted", reason: "验证器迭代次数超出安全边界" };
  }
  if (typeof obj.saltB64 !== "string" || typeof obj.hashB64 !== "string") {
    return { state: "corrupted", reason: "验证器缺少盐值或摘要字段" };
  }
  const salt = decodeStrictBase64(obj.saltB64);
  const expectedHash = decodeStrictBase64(obj.hashB64);
  if (!salt || !expectedHash) {
    return { state: "corrupted", reason: "验证器 Base64 解码失败" };
  }
  if (salt.byteLength < 8 || salt.byteLength > 64) {
    return { state: "corrupted", reason: "验证器盐长度非法" };
  }
  if (expectedHash.byteLength !== 32) {
    return { state: "corrupted", reason: "验证器摘要长度非法" };
  }
  return {
    state: "valid",
    record: {
      v: 1,
      ...(obj.alg !== undefined ? { alg: obj.alg } : {}),
      iters: obj.iters,
      saltB64: obj.saltB64,
      hashB64: obj.hashB64,
    },
    salt,
    expectedHash,
  };
}

export function parseWipeVerifier(raw: string | null | undefined): WipeVerifierRecord | null {
  const res = inspectWipeVerifier(raw);
  return res.state === "valid" ? res.record : null;
}

/** 结构化常量时间校验备用抹除口令（严格区分 match / mismatch / absent / corrupted） */
export async function verifyWipePassphraseDetailed(
  passphrase: string,
  storedRaw: string | null | undefined,
): Promise<PassphraseVerifyOutcome> {
  const inspected = inspectWipeVerifier(storedRaw);
  if (inspected.state === "absent") return { status: "absent" };
  if (inspected.state === "corrupted") return { status: "corrupted", reason: inspected.reason };
  if (!passphrase) return { status: "mismatch" };
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_verify_wipe_passphrase", { passphrase, storedRaw });
    return parseNativeVerifyOutcome(raw);
  }
  const actual = await deriveVerifierBytes(passphrase, inspected.salt, inspected.record.iters);
  return constantTimeEqual(actual, inspected.expectedHash) ? { status: "match" } : { status: "mismatch" };
}

/** 常量时间校验输入口令是否命中备用抹除口令（兼容布尔入口；需区分损坏与不匹配请使用 verifyWipePassphraseDetailed） */
export async function verifyWipePassphrase(passphrase: string, storedRaw: string | null | undefined): Promise<boolean> {
  const outcome = await verifyWipePassphraseDetailed(passphrase, storedRaw);
  return outcome.status === "match";
}

const PRIMARY_PASS_DOMAIN_PREFIX = "pigeon-primary-pass-v1:";

/** P0-01: 独立主口令证明（与 OpenPGP 私钥包解耦，防止私钥位翻转/包损坏时将正确口令误判为口令错误触发自动抹除） */
export async function createPrimaryPassphraseVerifier(
  passphrase: string,
  iters = DEFAULT_PBKDF2_ITERS,
): Promise<string> {
  if (!passphrase) {
    return "";
  }
  if (!Number.isInteger(iters) || iters < MIN_WIPE_PBKDF2_ITERS || iters > MAX_WIPE_PBKDF2_ITERS) {
    throw new Error("KDF 迭代次数超出安全边界");
  }
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_create_primary_passphrase_verifier", { passphrase, iters });
    if (typeof raw !== "string") {
      throw new Error("原生 KDF 返回了无效的主口令验证器记录");
    }
    const inspected = inspectWipeVerifier(raw);
    if (inspected.state !== "valid" || inspected.record.iters !== iters) {
      throw new Error("原生 KDF 返回了无效或迭代成本不匹配的主口令验证器记录");
    }
    return raw;
  }
  const salt = randomSeed(16);
  const hash = await deriveVerifierBytes(`${PRIMARY_PASS_DOMAIN_PREFIX}${passphrase}`, salt, iters);
  const record: WipeVerifierRecord = {
    v: 1,
    alg: "PBKDF2-SHA256",
    iters,
    saltB64: b64(salt),
    hashB64: b64(hash),
  };
  return JSON.stringify(record);
}

/** 结构化常量时间验证独立主口令证明（严格区分 match / mismatch / absent / corrupted） */
export async function verifyPrimaryPassphraseDetailed(
  passphrase: string,
  storedRaw: string | null | undefined,
): Promise<PassphraseVerifyOutcome> {
  const inspected = inspectWipeVerifier(storedRaw);
  if (inspected.state === "absent") return { status: "absent" };
  if (inspected.state === "corrupted") return { status: "corrupted", reason: inspected.reason };
  if (!passphrase) return { status: "mismatch" };
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_verify_primary_passphrase", { passphrase, storedRaw });
    return parseNativeVerifyOutcome(raw);
  }
  const actual = await deriveVerifierBytes(`${PRIMARY_PASS_DOMAIN_PREFIX}${passphrase}`, inspected.salt, inspected.record.iters);
  return constantTimeEqual(actual, inspected.expectedHash) ? { status: "match" } : { status: "mismatch" };
}

/** 常量时间验证输入口令是否与独立主口令证明一致（兼容布尔入口；需区分损坏与不匹配请使用 verifyPrimaryPassphraseDetailed） */
export async function verifyPrimaryPassphrase(
  passphrase: string,
  storedRaw: string | null | undefined,
): Promise<boolean> {
  const outcome = await verifyPrimaryPassphraseDetailed(passphrase, storedRaw);
  return outcome.status === "match";
}

export function parseFailedWipeLimit(raw: string | null | undefined): number {
  const n = Number.parseInt(String(raw ?? "0"), 10);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(20, Math.max(3, n));
}

export function parseFailedUnlockCount(raw: string | null | undefined): number {
  const n = Number.parseInt(String(raw ?? "0"), 10);
  if (!Number.isFinite(n) || n < 0) return 0;
  return n;
}
