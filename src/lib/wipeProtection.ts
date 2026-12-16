// 本地数据保护与抹除口令校验模块（PBKDF2-SHA256 310,000 次迭代 + 常量时间比对，不存明文）
import { b64, unb64 } from "./bundle";
import { randomSeed } from "./pq";

export const WIPE_VERIFIER_KEY = "wipe_pass_verifier_v1";
export const PRIMARY_PASSPHRASE_VERIFIER_KEY = "primary_pass_verifier_v1";
export const FAILED_WIPE_LIMIT_KEY = "failed_wipe_limit";
export const FAILED_UNLOCK_COUNT_KEY = "failed_unlock_count";
export const DEFAULT_FAILED_WIPE_LIMIT = 10;
export const ALLOWED_FAILED_WIPE_LIMITS = [0, 3, 5, 10, 15, 20] as const;

export const MIN_WIPE_PBKDF2_ITERS = 10_000;
export const MAX_WIPE_PBKDF2_ITERS = 1_000_000;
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

async function deriveVerifierBytes(passphrase: string, salt: Uint8Array, iters: number): Promise<Uint8Array> {
  const raw = new TextEncoder().encode(passphrase);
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

/** 严格检查备用口令验证器的版本、算法、KDF 成本边界与盐/摘要字节长度（P1-28） */
export function inspectWipeVerifier(raw: string | null | undefined): WipeVerifierInspection {
  if (!raw || !raw.trim()) return { state: "absent" };
  if (raw.length > 4096) return { state: "corrupted", reason: "验证器数据异常过大" };
  let obj: Partial<WipeVerifierRecord>;
  try {
    obj = JSON.parse(raw) as Partial<WipeVerifierRecord>;
  } catch {
    return { state: "corrupted", reason: "验证器 JSON 损坏" };
  }
  if (!obj || typeof obj !== "object") {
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
  let salt: Uint8Array;
  let expectedHash: Uint8Array;
  try {
    salt = unb64(obj.saltB64);
    expectedHash = unb64(obj.hashB64);
  } catch {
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
    record: obj as WipeVerifierRecord,
    salt,
    expectedHash,
  };
}

export function parseWipeVerifier(raw: string | null | undefined): WipeVerifierRecord | null {
  const res = inspectWipeVerifier(raw);
  return res.state === "valid" ? res.record : null;
}

/** 常量时间校验输入口令是否命中备用抹除口令 */
export async function verifyWipePassphrase(passphrase: string, storedRaw: string | null | undefined): Promise<boolean> {
  if (!passphrase) return false;
  const inspected = inspectWipeVerifier(storedRaw);
  if (inspected.state !== "valid") return false;
  const actual = await deriveVerifierBytes(passphrase, inspected.salt, inspected.record.iters);
  return constantTimeEqual(actual, inspected.expectedHash);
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

/** 常量时间验证输入口令是否与独立主口令证明一致 */
export async function verifyPrimaryPassphrase(
  passphrase: string,
  storedRaw: string | null | undefined,
): Promise<boolean> {
  if (!passphrase) return false;
  const inspected = inspectWipeVerifier(storedRaw);
  if (inspected.state !== "valid") return false;
  const actual = await deriveVerifierBytes(`${PRIMARY_PASS_DOMAIN_PREFIX}${passphrase}`, inspected.salt, inspected.record.iters);
  return constantTimeEqual(actual, inspected.expectedHash);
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
