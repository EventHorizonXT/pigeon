// 本地数据保护与抹除口令校验模块（PBKDF2-SHA256 310,000 次迭代 + 常量时间比对，不存明文）
import { b64, unb64 } from "./bundle";
import { randomSeed } from "./pq";

export const WIPE_VERIFIER_KEY = "wipe_pass_verifier_v1";
export const FAILED_WIPE_LIMIT_KEY = "failed_wipe_limit";
export const FAILED_UNLOCK_COUNT_KEY = "failed_unlock_count";
export const DEFAULT_FAILED_WIPE_LIMIT = 10;

const DEFAULT_PBKDF2_ITERS = 310_000;

export interface WipeVerifierRecord {
  v: 1;
  iters: number;
  saltB64: string;
  hashB64: string;
}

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
  const salt = randomSeed(16);
  const hash = await deriveVerifierBytes(passphrase, salt, iters);
  const record: WipeVerifierRecord = {
    v: 1,
    iters,
    saltB64: b64(salt),
    hashB64: b64(hash),
  };
  return JSON.stringify(record);
}

export function parseWipeVerifier(raw: string | null | undefined): WipeVerifierRecord | null {
  if (!raw) return null;
  try {
    const obj = JSON.parse(raw) as Partial<WipeVerifierRecord>;
    if (
      obj.v !== 1 ||
      typeof obj.iters !== "number" ||
      obj.iters < 10_000 ||
      typeof obj.saltB64 !== "string" ||
      typeof obj.hashB64 !== "string"
    ) {
      return null;
    }
    return obj as WipeVerifierRecord;
  } catch {
    return null;
  }
}

/** 常量时间校验输入口令是否命中备用抹除口令 */
export async function verifyWipePassphrase(passphrase: string, storedRaw: string | null | undefined): Promise<boolean> {
  if (!passphrase) return false;
  const record = parseWipeVerifier(storedRaw);
  if (!record) return false;
  try {
    const salt = unb64(record.saltB64);
    const expected = unb64(record.hashB64);
    if (salt.byteLength < 8 || expected.byteLength !== 32) return false;
    const actual = await deriveVerifierBytes(passphrase, salt, record.iters);
    return constantTimeEqual(actual, expected);
  } catch {
    return false;
  }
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
