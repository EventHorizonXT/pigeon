// 密鸽抗量子密码层（PigeonPQ v1）
// 混合 KEM：X25519 + ML-KEM-768（FIPS 203），组合器沿用 OpenPGP PQ 草案风格
//   SHA3-256( ss_mlkem || ss_x25519 || ct || pk_mlkem || domSep || len(domSep) )
// 只要 X25519 与 ML-KEM 之一未被攻破，会话密钥即安全。
// 签名：Ed25519（经典）+ ML-DSA-65（FIPS 204）双签，验证需两者同时通过。
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { randomBytes } from "@noble/hashes/utils.js";

export const PQ_VERSION = "PigeonPQ-v1";
export const HKDF_MAX_OUTPUT_LEN = 255 * 32;
const DOM_SEP = new TextEncoder().encode("pigeon/hybrid-kem/X25519-MLKEM768/v1");
const ED25519_L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;

export function randomSeed(len = 32): Uint8Array {
  return randomBytes(len);
}

// ---------- ML-KEM-768（封装型 KEM） ----------

export interface KemKeyPair {
  publicKey: Uint8Array; // 1184
  secretKey: Uint8Array; // 2400
}

export function kemKeygen(seed?: Uint8Array): KemKeyPair {
  return seed ? ml_kem768.keygen(seed) : ml_kem768.keygen();
}

export function kemEncapsulate(peerPublicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  return ml_kem768.encapsulate(peerPublicKey);
}

export function kemDecapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_kem768.decapsulate(cipherText, secretKey);
}

// ---------- X25519 ----------

export function x25519Keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const sk = seed ?? randomBytes(32);
  return { publicKey: x25519.getPublicKey(sk), secretKey: sk };
}

export function x25519Shared(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  return x25519.getSharedSecret(secretKey, peerPublicKey);
}

// ---------- 混合组合器 ----------

/**
 * 混合 KEM 组合器（OpenPGP PQ 草案风格，带域分离与长度绑定）：
 * ss = SHA3-256( ss_mlkem || ss_x25519 || ct || pk_mlkem || DOM_SEP || len(DOM_SEP) )
 * 单侧失效不危及会话密钥。
 */
export function hybridCombine(
  ssMlkem: Uint8Array,
  ssX25519: Uint8Array,
  kemCiphertext: Uint8Array,
  kemPublicKey: Uint8Array,
): Uint8Array {
  const lenBuf = new Uint8Array(8);
  new DataView(lenBuf.buffer).setBigUint64(0, BigInt(DOM_SEP.length));
  const total = ssMlkem.length + ssX25519.length + kemCiphertext.length + kemPublicKey.length + DOM_SEP.length + 8;
  const buf = new Uint8Array(total);
  let off = 0;
  buf.set(ssMlkem, off); off += ssMlkem.length;
  buf.set(ssX25519, off); off += ssX25519.length;
  buf.set(kemCiphertext, off); off += kemCiphertext.length;
  buf.set(kemPublicKey, off); off += kemPublicKey.length;
  buf.set(DOM_SEP, off); off += DOM_SEP.length;
  buf.set(lenBuf, off);
  return sha3_256(buf);
}

// ---------- HKDF（每收件人派生） ----------

export function deriveKey(ikm: Uint8Array, salt: Uint8Array, info: string, length = 32): Uint8Array {
  if (!Number.isInteger(length) || length < 1 || length > HKDF_MAX_OUTPUT_LEN) {
    throw new RangeError(`HKDF output length must be an integer in 1..=${HKDF_MAX_OUTPUT_LEN}, got ${length}`);
  }
  return hkdf(sha256, ikm, salt, new TextEncoder().encode(info), length);
}

// ---------- AEAD（XChaCha20-Poly1305，24 字节随机 nonce） ----------

export function aeadEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
  return xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
}

export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array {
  return xchacha20poly1305(key, nonce, aad).decrypt(ciphertext);
}

// ---------- ML-DSA-65 双签辅助（与 Ed25519 组合使用） ----------

export interface DsaKeyPair {
  publicKey: Uint8Array; // 1952
  secretKey: Uint8Array; // 4032
}

export function dsaKeygen(seed?: Uint8Array): DsaKeyPair {
  return seed ? ml_dsa65.keygen(seed) : ml_dsa65.keygen();
}

export function dsaSign(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ml_dsa65.sign(message, secretKey);
}

export function dsaVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// ---------- Ed25519 严格无余因子验签（与 Rust `pigeon-core::pq::ed25519_verify` 逐规则等价） ----------

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

/**
 * 密鸽 Ed25519 严格无余因子验签配置文件（Pigeon Ed25519 Strict Profile）：
 * 1. 公钥 32B、签名 64B；
 * 2. A 与 R 均为规范编码（0 <= y < 2^255 - 19，拒绝 x=0 且符号位为 1）的曲线点；
 * 3. 标量 S 满足 0 <= S < L；
 * 4. 拒绝小阶公钥 A 与小阶承诺点 R（!A.isSmallOrder() && !R.isSmallOrder()）；
 * 5. 校验无余因子方程 [S]B == R + [k]A（k = SHA-512(R || A || M) mod L）。
 */
export function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== 32) return false;
  if (!(signature instanceof Uint8Array) || signature.byteLength !== 64) return false;
  const rBytes = signature.subarray(0, 32);
  const s = bytesToBigIntLE(signature.subarray(32, 64));
  if (s >= ED25519_L) return false;
  try {
    const A = ed25519.Point.fromBytes(publicKey, false);
    const R = ed25519.Point.fromBytes(rBytes, false);
    if (A.isSmallOrder() || R.isSmallOrder()) return false;
    const hInput = new Uint8Array(64 + message.byteLength);
    hInput.set(rBytes, 0);
    hInput.set(publicKey, 32);
    hInput.set(message, 64);
    const k = bytesToBigIntLE(sha512(hInput)) % ED25519_L;
    const SB = ed25519.Point.BASE.multiplyUnsafe(s);
    const RkA = R.add(A.multiplyUnsafe(k));
    return RkA.equals(SB);
  } catch {
    return false;
  }
}

export { sha256, sha3_256 };
