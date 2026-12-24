// 密码学鉴权工具：常量时间口令比较、严格规范 Base64、单块 OpenPGP 公钥生命周期校验、分离签名与 BundleV2 交叉验签
import * as openpgp from "openpgp";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { isValidFpr, normalizeFpr } from "./config.js";

const ED25519_L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
const BUNDLE_VERSION = 2;
const MAX_BUNDLE_GEN = 0xffff_ffff;
const ED25519_PK_BYTES = 32;
const X25519_PK_BYTES = 32;
const ML_KEM_768_PK_BYTES = 1184;
const ML_DSA_65_PK_BYTES = 1952;
const ED25519_SIG_BYTES = 64;
const ML_DSA_65_SIG_BYTES = 3309;

const encoder = new TextEncoder();

export const MAX_PUBLIC_KEY_BYTES = 64 * 1024;
export const MAX_BUNDLE_BYTES = 64 * 1024;
export const MAX_SIG_BYTES = 64 * 1024;

const ALLOWED_PUBLIC_KEY_SUBSEQUENT_TAGS = new Set<number>([
  2, // Signature
  13, // User ID
  14, // Public-Subkey
  17, // User Attribute
]);

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function randomHex(byteLength: number): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return bytesToHex(await sha256Bytes(bytes));
}

/** 常量时间口令比较：先各自 SHA-256 映射到等长 32 字节摘要，再逐字节 XOR */
export async function constantTimeSecretEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([
    sha256Bytes(encoder.encode(a)),
    sha256Bytes(encoder.encode(b)),
  ]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) {
    diff |= ha[i] ^ hb[i];
  }
  return diff === 0;
}

/** 严格规范标准 Base64 解码：拒绝空白字符、缺失填充、非规范尾部填充位及超长输入 */
export function decodeStrictBase64Bounded(raw: string, maxBytes: number): Uint8Array {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error("Base64 内容不能为空");
  }
  const maxB64Len = Math.ceil(maxBytes / 3) * 4;
  if (raw.length > maxB64Len) {
    throw new Error("Base64 内容超过长度上限");
  }
  if ((raw.length & 3) !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(raw)) {
    throw new Error("Base64 格式无效或包含非法空白/字符");
  }
  let bin: string;
  try {
    bin = atob(raw);
  } catch {
    throw new Error("Base64 解码失败");
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  if (out.byteLength > maxBytes) {
    throw new Error("Base64 解码后超过字节上限");
  }
  if (bytesToBase64(out) !== raw) {
    throw new Error("Base64 必须为严格规范编码");
  }
  return out;
}

function computeCrc24(bytes: Uint8Array): number {
  let crc = 0x00b704ce;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 16;
    for (let j = 0; j < 8; j++) {
      crc <<= 1;
      if ((crc & 0x01000000) !== 0) {
        crc ^= 0x01864cfb;
      }
    }
  }
  return crc & 0x00ffffff;
}

function dearmorSinglePublicKey(armored: string): Uint8Array {
  const lines = armored.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  if (lines.length < 3) {
    throw new Error("公钥 Armor 格式不完整");
  }
  const beginCount = lines.filter((l) => /-----BEGIN PGP /i.test(l)).length;
  const endCount = lines.filter((l) => /-----END PGP /i.test(l)).length;
  if (beginCount !== 1 || endCount !== 1) {
    throw new Error("仅允许单个 OpenPGP 公钥块");
  }
  if (lines[0].trim() !== "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
    throw new Error("仅允许提交 OpenPGP 公钥块");
  }
  const lastIdx = lines.length - 1;
  if (lines[lastIdx].trim() !== "-----END PGP PUBLIC KEY BLOCK-----") {
    throw new Error("公钥 Armor 结尾无效");
  }

  let i = 1;
  // 跳过可选 Armor 头部行直到空行（RFC 4880 / 9580）
  while (i < lastIdx && lines[i].trim() !== "") {
    if (!lines[i].includes(":")) {
      throw new Error("公钥 Armor 头部格式无效");
    }
    i += 1;
  }
  if (i >= lastIdx) {
    throw new Error("公钥 Armor 缺少正文分隔空行");
  }
  i += 1; // 跳过空行

  let crcLine: string | null = null;
  const bodyChunks: string[] = [];
  for (; i < lastIdx; i++) {
    const line = lines[i].trim();
    if (!line) {
      throw new Error("公钥 Armor 正文包含非法空行");
    }
    if (line.startsWith("=")) {
      if (i !== lastIdx - 1) {
        throw new Error("公钥 Armor 校验和位置无效");
      }
      crcLine = line.slice(1);
      break;
    }
    bodyChunks.push(line);
  }
  const joinedBody = bodyChunks.join("");
  if (!joinedBody) {
    throw new Error("公钥 Armor 正文为空");
  }
  const packetBytes = decodeStrictBase64Bounded(joinedBody, MAX_PUBLIC_KEY_BYTES);

  // 若存在 CRC-24 行（v4 必有，RFC 9580 v6 可选），严格校验校验和
  if (crcLine !== null) {
    const crcBytes = decodeStrictBase64Bounded(crcLine, 3);
    if (crcBytes.length !== 3) {
      throw new Error("公钥 Armor CRC-24 校验和长度无效");
    }
    const declared = (crcBytes[0] << 16) | (crcBytes[1] << 8) | crcBytes[2];
    const computed = computeCrc24(packetBytes);
    if (declared !== computed) {
      throw new Error("公钥 Armor CRC-24 校验失败");
    }
  }

  return packetBytes;
}

/** 严格校验 OpenPGP 单个 Public-Key 报文帧边界（拒绝双公钥拼接、私钥包、Tag-0、不定长或尾部垃圾字节） */
function validateSinglePublicKeyPacketFraming(bytes: Uint8Array): void {
  if (bytes.length === 0) {
    throw new Error("公钥报文为空");
  }
  let offset = 0;
  let packetCount = 0;

  while (offset < bytes.length) {
    const header = bytes[offset++];
    if ((header & 0x80) === 0) {
      throw new Error("无效的 OpenPGP 报文头");
    }

    let tag: number;
    let bodyLen: number;

    if ((header & 0x40) !== 0) {
      // 新格式报文头（RFC 4880 §4.2.2 / RFC 9580）
      tag = header & 0x3f;
      if (offset >= bytes.length) throw new Error("公钥报文长度截断");
      const firstLen = bytes[offset++];
      if (firstLen < 192) {
        bodyLen = firstLen;
      } else if (firstLen <= 223) {
        if (offset >= bytes.length) throw new Error("公钥报文长度截断");
        bodyLen = ((firstLen - 192) << 8) + bytes[offset++] + 192;
      } else if (firstLen === 255) {
        if (offset + 4 > bytes.length) throw new Error("公钥报文长度截断");
        bodyLen =
          ((bytes[offset] << 24) >>> 0) +
          (bytes[offset + 1] << 16) +
          (bytes[offset + 2] << 8) +
          bytes[offset + 3];
        offset += 4;
      } else {
        throw new Error("公钥报文禁止使用分片不定长度");
      }
    } else {
      // 旧格式报文头（RFC 4880 §4.2.1）
      tag = (header >> 2) & 0x0f;
      const lenType = header & 0x03;
      if (lenType === 0) {
        if (offset + 1 > bytes.length) throw new Error("公钥报文长度截断");
        bodyLen = bytes[offset++];
      } else if (lenType === 1) {
        if (offset + 2 > bytes.length) throw new Error("公钥报文长度截断");
        bodyLen = (bytes[offset] << 8) + bytes[offset + 1];
        offset += 2;
      } else if (lenType === 2) {
        if (offset + 4 > bytes.length) throw new Error("公钥报文长度截断");
        bodyLen =
          ((bytes[offset] << 24) >>> 0) +
          (bytes[offset + 1] << 16) +
          (bytes[offset + 2] << 8) +
          bytes[offset + 3];
        offset += 4;
      } else {
        throw new Error("公钥报文禁止使用不定长度");
      }
    }

    if (tag === 0 || tag === 5 || tag === 7) {
      throw new Error("公钥包含保留或私钥报文");
    }
    if (packetCount === 0) {
      if (tag !== 6) {
        throw new Error("公钥首包必须为 Public-Key 报文");
      }
    } else if (!ALLOWED_PUBLIC_KEY_SUBSEQUENT_TAGS.has(tag)) {
      throw new Error("仅允许单个 OpenPGP 公钥及其子钥/签名报文");
    }

    if (bodyLen < 0 || offset + bodyLen > bytes.length) {
      throw new Error("公钥报文长度越界");
    }
    offset += bodyLen;
    packetCount += 1;
  }

  if (packetCount === 0 || offset !== bytes.length) {
    throw new Error("公钥报文结构异常");
  }
}

export interface ParsedActivePublicKey {
  fingerprint: string;
  normalizedKey: string;
  key: openpgp.PublicKey;
}

/**
 * 严格解析单个 OpenPGP 公钥并校验当前时间点仍然有效：
 * - 长度 <= 64 KiB
 * - 拒绝私钥块、多公钥拼接、非法 CRC-24 与保留 Tag-0
 * - 校验主钥未吊销、未过期且具备有效签名能力
 */
export async function parseAndValidatePublicKeyActive(
  armored: string,
  now: Date = new Date(),
): Promise<ParsedActivePublicKey> {
  if (typeof armored !== "string") {
    throw new Error("公钥格式无效");
  }
  const trimmed = armored.trim();
  if (!trimmed) {
    throw new Error("公钥不能为空");
  }
  if (encoder.encode(trimmed).byteLength > MAX_PUBLIC_KEY_BYTES) {
    throw new Error("公钥数据超过 64 KiB 上限");
  }
  if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(trimmed)) {
    throw new Error("禁止提交私钥块，请仅提交公钥");
  }

  const rawPackets = dearmorSinglePublicKey(trimmed);
  validateSinglePublicKeyPacketFraming(rawPackets);

  const key = await openpgp.readKey({ armoredKey: trimmed });
  if (key.isPrivate()) {
    throw new Error("禁止提交私钥，请仅提交公钥");
  }
  const fpr = normalizeFpr(key.getFingerprint());
  if (!isValidFpr(fpr)) {
    throw new Error(`指纹长度异常: ${fpr}`);
  }

  // 校验证书当前处于激活状态：未吊销、未过期、且至少存在一个有效签名密钥/子钥
  try {
    await key.verifyPrimaryKey(now);
  } catch {
    throw new Error("公钥主钥校验失败、已吊销或已过期");
  }
  if (await key.isRevoked(undefined, undefined, now)) {
    throw new Error("公钥已被吊销");
  }
  const expiration = await key.getExpirationTime(undefined, undefined);
  if (expiration instanceof Date && expiration.getTime() <= now.getTime()) {
    throw new Error("公钥已过期");
  }
  try {
    await key.getSigningKey(undefined, now);
  } catch {
    throw new Error("公钥缺少可用的有效签名密钥");
  }

  return { fingerprint: fpr, normalizedKey: trimmed, key };
}

export function authPayload(kind: "pigeon-register" | "pigeon-auth", fpr: string, nonce: string): Uint8Array {
  return encoder.encode(`${kind}:${fpr}:${nonce}`);
}

/** 验证二进制分离 OpenPGP 签名（强制校验公钥活性、未吊销、未过期与签名用途） */
export async function verifyDetachedSignature(
  armoredPublicKey: string,
  sigB64: string,
  data: Uint8Array,
  now: Date = new Date(),
): Promise<boolean> {
  try {
    const { key } = await parseAndValidatePublicKeyActive(armoredPublicKey, now);
    const sigBytes = decodeStrictBase64Bounded(sigB64, MAX_SIG_BYTES);
    const signature = await openpgp.readSignature({ binarySignature: sigBytes });
    const message = await openpgp.createMessage({ binary: data });
    const result = await openpgp.verify({
      message,
      verificationKeys: key,
      signature,
      date: now,
    });
    if (!result.signatures.length) return false;
    for (const s of result.signatures) {
      try {
        if ((await s.verified) === true) return true;
      } catch {
        // 尝试下一个签名
      }
    }
    return false;
  } catch {
    return false;
  }
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

/** 严格无余因子 Ed25519 验签（与 src/lib/pq.ts 及 pigeon-core::pq::ed25519_verify 对齐） */
function verifyEd25519Strict(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.byteLength !== ED25519_PK_BYTES || signature.byteLength !== ED25519_SIG_BYTES) {
    return false;
  }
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

function verifyMlDsa65(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.byteLength !== ML_DSA_65_PK_BYTES || signature.byteLength !== ML_DSA_65_SIG_BYTES) {
    return false;
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function isExactU32(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_BUNDLE_GEN;
}

function isExactSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v);
}

function validateDualSigPair(val: unknown, label: string): { edBytes: Uint8Array; pqBytes: Uint8Array } {
  if (!isPlainObject(val)) {
    throw new Error(`密钥束缺少有效签名对象 ${label}`);
  }
  if (typeof val.ed !== "string" || typeof val.pq !== "string") {
    throw new Error(`密钥束 ${label} 缺少完整的 Ed25519 与 ML-DSA-65 双签名`);
  }
  const edBytes = decodeStrictBase64Bounded(val.ed, ED25519_SIG_BYTES);
  if (edBytes.byteLength !== ED25519_SIG_BYTES) {
    throw new Error(`密钥束 ${label}.ed 长度必须为 64 字节`);
  }
  const pqBytes = decodeStrictBase64Bounded(val.pq, ML_DSA_65_SIG_BYTES);
  if (pqBytes.byteLength !== ML_DSA_65_SIG_BYTES) {
    throw new Error(`密钥束 ${label}.pq 长度必须为 3309 字节`);
  }
  return { edBytes, pqBytes };
}

function validateOptionalCerts(raw: unknown): void {
  if (raw === undefined) return;
  if (!Array.isArray(raw)) {
    throw new Error("密钥束 certs 必须为数组");
  }
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw[i];
    if (!isPlainObject(c)) {
      throw new Error(`密钥束 certs[${i}] 必须为对象`);
    }
    if (
      !isExactU32(c.v) ||
      typeof c.org !== "string" ||
      typeof c.subject !== "string" ||
      typeof c.subjectPq !== "string" ||
      (c.role !== "root" && c.role !== "admin" && c.role !== "member") ||
      !isExactSafeInt(c.notBefore) ||
      !isExactSafeInt(c.notAfter) ||
      typeof c.issuer !== "string"
    ) {
      throw new Error(`密钥束 certs[${i}] 字段结构无效`);
    }
    validateDualSigPair(c.sigs, `certs[${i}].sigs`);
  }
}

function validateOptionalRevocations(raw: unknown): void {
  if (raw === undefined) return;
  if (!Array.isArray(raw)) {
    throw new Error("密钥束 revocations 必须为数组");
  }
  for (let i = 0; i < raw.length; i += 1) {
    const r = raw[i];
    if (!isPlainObject(r)) {
      throw new Error(`密钥束 revocations[${i}] 必须为对象`);
    }
    if (
      !isExactU32(r.v) ||
      typeof r.subject !== "string" ||
      typeof r.by !== "string" ||
      !isExactSafeInt(r.at) ||
      typeof r.reason !== "string"
    ) {
      throw new Error(`密钥束 revocations[${i}] 字段结构无效`);
    }
    validateDualSigPair(r.sigs, `revocations[${i}].sigs`);
  }
}

function pqFingerprint(keys: { edPk: string; mldsaPk: string; kemPk: string; xPk: string }): string {
  return bytesToHex(sha3_256(encoder.encode(`${keys.edPk}:${keys.mldsaPk}:${keys.kemPk}:${keys.xPk}:${BUNDLE_VERSION}`)));
}

function pqIdentityAnchor(keys: { edPk: string; mldsaPk: string }): string {
  return bytesToHex(sha3_256(encoder.encode(`${keys.edPk}:${keys.mldsaPk}:anchor:${BUNDLE_VERSION}`)));
}

export interface ValidatedBundleInfo {
  generation: number;
  hash: string;
  anchor: string;
  /** R2-P0-01: 核心密钥材料摘要（排除易变签名 sigs/pgpSig、createdAt、certs、revocations） */
  materialHash: string;
  /** 规范化排序后的证书集合 */
  certs: string[];
  /** 规范化排序后的吊销声明集合 */
  revocations: string[];
}

function extractCanonicalSet(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const set = new Set<string>();
  for (const item of raw) {
    set.add(canonicalJson(item));
  }
  return [...set].sort();
}

/**
 * 从单块 OpenPGP 公钥 Armor 中提取与排版/包头封装无关的规范公钥材料摘要：
 * 仅对不可变的主公钥报文体（Tag 6）与规范排序的子公钥报文体（Tag 14）做 SHA-256 摘要，
 * 消除 openpgp.js（60 列换行 / Armor 头）与 rPGP（64 列换行 / 报文头重编码）之间的伪差异，
 * 同时仍能严格捕获主钥或任意加密子钥的真实篡改。
 */
function extractCanonicalOpenPgpKeyMaterialDigest(armored: string): string | null {
  const trimmed = armored.trim();
  if (!trimmed.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")) return null;
  let bytes: Uint8Array;
  try {
    bytes = dearmorSinglePublicKey(trimmed);
  } catch {
    return null;
  }
  if (bytes.length === 0) return null;

  let offset = 0;
  let packetCount = 0;
  let primaryDigest: string | null = null;
  const subkeyDigests: string[] = [];

  while (offset < bytes.length) {
    const header = bytes[offset++];
    if ((header & 0x80) === 0) return null;

    let tag: number;
    let bodyLen: number;
    if ((header & 0x40) !== 0) {
      tag = header & 0x3f;
      if (offset >= bytes.length) return null;
      const firstLen = bytes[offset++];
      if (firstLen < 192) {
        bodyLen = firstLen;
      } else if (firstLen <= 223) {
        if (offset >= bytes.length) return null;
        bodyLen = ((firstLen - 192) << 8) + bytes[offset++] + 192;
      } else if (firstLen === 255) {
        if (offset + 4 > bytes.length) return null;
        bodyLen =
          ((bytes[offset] << 24) >>> 0) +
          (bytes[offset + 1] << 16) +
          (bytes[offset + 2] << 8) +
          bytes[offset + 3];
        offset += 4;
      } else {
        return null;
      }
    } else {
      tag = (header >> 2) & 0x0f;
      const lenType = header & 0x03;
      if (lenType === 0) {
        if (offset + 1 > bytes.length) return null;
        bodyLen = bytes[offset++];
      } else if (lenType === 1) {
        if (offset + 2 > bytes.length) return null;
        bodyLen = (bytes[offset] << 8) + bytes[offset + 1];
        offset += 2;
      } else if (lenType === 2) {
        if (offset + 4 > bytes.length) return null;
        bodyLen =
          ((bytes[offset] << 24) >>> 0) +
          (bytes[offset + 1] << 16) +
          (bytes[offset + 2] << 8) +
          bytes[offset + 3];
        offset += 4;
      } else {
        return null;
      }
    }

    if (tag === 0 || tag === 5 || tag === 7) return null;
    if (packetCount === 0) {
      if (tag !== 6) return null;
    } else if (!ALLOWED_PUBLIC_KEY_SUBSEQUENT_TAGS.has(tag)) {
      return null;
    }
    if (bodyLen < 0 || offset + bodyLen > bytes.length) return null;

    const body = bytes.subarray(offset, offset + bodyLen);
    if (tag === 6) {
      primaryDigest = bytesToHex(sha256(body));
    } else if (tag === 14) {
      subkeyDigests.push(bytesToHex(sha256(body)));
    }
    offset += bodyLen;
    packetCount += 1;
  }

  if (packetCount === 0 || offset !== bytes.length || !primaryDigest) return null;
  subkeyDigests.sort();
  const payload = canonicalJson({ primary: primaryDigest, subkeys: subkeyDigests });
  return `pgp-pk-v1:${bytesToHex(sha256(encoder.encode(payload)))}`;
}

function computeBundleMaterialHash(obj: Record<string, unknown>): string {
  const core: Record<string, unknown> = {};
  let pgpCanonicalized = false;
  for (const [k, v] of Object.entries(obj)) {
    if (k === "sigs" || k === "pgpSig" || k === "createdAt" || k === "certs" || k === "revocations") {
      continue;
    }
    if (k === "pgpFpr" && typeof v === "string") {
      core[k] = normalizeFpr(v);
    } else if (k === "pgp" && typeof v === "string") {
      const digest = extractCanonicalOpenPgpKeyMaterialDigest(v);
      if (digest) {
        core[k] = digest;
        pgpCanonicalized = true;
      } else {
        core[k] = v.replace(/\r\n/g, "\n").trim();
      }
    } else {
      core[k] = v;
    }
  }
  // 当 pgp 已规范化为真实主公钥+子公钥报文摘要时，主公钥报文体严格决定 pgpFpr；
  // 剔除可选 pgpFpr 避免旧版省略 pgpFpr 与新版显式携带 pgpFpr 产生伪冲突
  if (pgpCanonicalized) {
    delete core.pgpFpr;
  }
  if (core.gen === undefined || core.gen === null) {
    core.gen = 1;
  }
  if (!("kemPrevPk" in core)) core.kemPrevPk = null;
  if (!("xPrevPk" in core)) core.xPrevPk = null;
  if (
    (core.pqAnchor === undefined || core.pqAnchor === null || core.pqAnchor === "") &&
    typeof core.edPk === "string" &&
    core.edPk &&
    typeof core.mldsaPk === "string" &&
    core.mldsaPk
  ) {
    core.pqAnchor = pqIdentityAnchor({ edPk: core.edPk, mldsaPk: core.mldsaPk });
  }
  return bytesToHex(sha256(encoder.encode(canonicalJson(core))));
}

/** 同步提取已入库 BundleV2 的代次、规范摘要、核心材料摘要与证书/吊销集合（供单事务单调校验使用，P1-05 / R2-P0-01） */
export function inspectStoredBundleMeta(rawBundle: string | null | undefined): ValidatedBundleInfo | null {
  if (typeof rawBundle !== "string") return null;
  const trimmed = rawBundle.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!isPlainObject(parsed)) return null;
  let generation = 1;
  if (
    typeof parsed.gen === "number" &&
    Number.isSafeInteger(parsed.gen) &&
    parsed.gen >= 1 &&
    parsed.gen <= MAX_BUNDLE_GEN
  ) {
    generation = parsed.gen;
  }
  const anchor =
    typeof parsed.edPk === "string" && parsed.edPk && typeof parsed.mldsaPk === "string" && parsed.mldsaPk
      ? pqIdentityAnchor({ edPk: parsed.edPk, mldsaPk: parsed.mldsaPk })
      : "";
  const hash = bytesToHex(sha256(encoder.encode(canonicalJson(parsed))));
  const materialHash = computeBundleMaterialHash(parsed);
  const certs = extractCanonicalSet(parsed.certs);
  const revocations = extractCanonicalSet(parsed.revocations);
  return { generation, hash, anchor, materialHash, certs, revocations };
}

/**
 * 严格校验注册/认证/更新携带的 BundleV2（与 src/lib/bundle.ts 和 pigeon-core/src/bundle.rs 完全对齐）：
 * - 64 KiB 上限、禁私钥块、v === 2
 * - 校验 gen ∈ [1, 4294967295]（若提供）、createdAt 为有限数（若提供）
 * - 严格规范 Base64 并校验精确字节长度：edPk (32B), xPk (32B), kemPk (1184B), mldsaPk (1952B)
 * - 校验 pqFpr 与可选 pqAnchor SHA3-256 摘要
 * - 校验 ECMAScript UTF-16 规范 JSON 的 Ed25519 + ML-DSA-65 双自签名
 * - 校验内嵌 OpenPGP 公钥活性与账号指纹一致，若存在 pgpSig 则验证绑定签名
 */
export async function validateBundle(
  rawBundle: string,
  expectedFpr: string,
  now: Date = new Date(),
): Promise<ValidatedBundleInfo> {
  if (typeof rawBundle !== "string") {
    throw new Error("密钥束格式无效");
  }
  if (encoder.encode(rawBundle).byteLength > MAX_BUNDLE_BYTES) {
    throw new Error("密钥束数据超过 64 KiB 上限");
  }
  if (/BEGIN PGP PRIVATE KEY BLOCK/i.test(rawBundle)) {
    throw new Error("密钥束禁止包含私钥块");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBundle);
  } catch {
    throw new Error("密钥束不是有效的 JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("密钥束结构必须为 JSON 对象");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== BUNDLE_VERSION) {
    throw new Error("密钥束版本必须为 2");
  }
  if (typeof obj.pgp !== "string" || !obj.pgp.trim()) {
    throw new Error("密钥束缺少内嵌 PGP 公钥");
  }
  if (obj.edPk === undefined || typeof obj.edPk !== "string") {
    throw new Error("密钥束缺少有效 edPk");
  }
  if (obj.xPk === undefined || typeof obj.xPk !== "string") {
    throw new Error("密钥束缺少有效 xPk");
  }
  if (obj.kemPk === undefined || typeof obj.kemPk !== "string") {
    throw new Error("密钥束缺少有效 kemPk");
  }
  if (obj.mldsaPk === undefined || typeof obj.mldsaPk !== "string") {
    throw new Error("密钥束缺少有效 mldsaPk");
  }
  if (typeof obj.pqFpr !== "string" || !obj.pqFpr) {
    throw new Error("密钥束缺少有效 pqFpr");
  }
  if (obj.kemPrevPk !== undefined && obj.kemPrevPk !== null && typeof obj.kemPrevPk !== "string") {
    throw new Error("密钥束 kemPrevPk 格式无效");
  }
  if (obj.xPrevPk !== undefined && obj.xPrevPk !== null && typeof obj.xPrevPk !== "string") {
    throw new Error("密钥束 xPrevPk 格式无效");
  }
  if (obj.createdAt !== undefined && (typeof obj.createdAt !== "number" || !Number.isFinite(obj.createdAt))) {
    throw new Error("密钥束 createdAt 格式无效");
  }
  validateOptionalCerts(obj.certs);
  validateOptionalRevocations(obj.revocations);
  let gen = 1;
  if (obj.gen !== undefined) {
    if (
      typeof obj.gen !== "number" ||
      !Number.isSafeInteger(obj.gen) ||
      obj.gen < 1 ||
      obj.gen > MAX_BUNDLE_GEN
    ) {
      throw new Error("密钥束 gen 代次无效");
    }
    gen = obj.gen;
  }

  const edPkBytes = decodeStrictBase64Bounded(obj.edPk, ED25519_PK_BYTES);
  if (edPkBytes.byteLength !== ED25519_PK_BYTES) {
    throw new Error("密钥束 edPk 长度必须为 32 字节");
  }
  const xPkBytes = decodeStrictBase64Bounded(obj.xPk, X25519_PK_BYTES);
  if (xPkBytes.byteLength !== X25519_PK_BYTES) {
    throw new Error("密钥束 xPk 长度必须为 32 字节");
  }
  const kemPkBytes = decodeStrictBase64Bounded(obj.kemPk, ML_KEM_768_PK_BYTES);
  if (kemPkBytes.byteLength !== ML_KEM_768_PK_BYTES) {
    throw new Error("密钥束 kemPk 长度必须为 1184 字节");
  }
  const mldsaPkBytes = decodeStrictBase64Bounded(obj.mldsaPk, ML_DSA_65_PK_BYTES);
  if (mldsaPkBytes.byteLength !== ML_DSA_65_PK_BYTES) {
    throw new Error("密钥束 mldsaPk 长度必须为 1952 字节");
  }

  const edPk = obj.edPk;
  const xPk = obj.xPk;
  const kemPk = obj.kemPk;
  const mldsaPk = obj.mldsaPk;

  if (pqFingerprint({ edPk, mldsaPk, kemPk, xPk }) !== obj.pqFpr) {
    throw new Error("密钥束 pqFpr 摘要不匹配");
  }
  if (obj.pqAnchor !== undefined) {
    if (typeof obj.pqAnchor !== "string" || obj.pqAnchor !== pqIdentityAnchor({ edPk, mldsaPk })) {
      throw new Error("密钥束 pqAnchor 摘要不匹配");
    }
  }

  const { edBytes: edSigBytes, pqBytes: pqSigBytes } = validateDualSigPair(obj.sigs, "sigs");

  const { sigs: _omittedSigs, ...base } = obj;
  const canonicalBaseBytes = encoder.encode(canonicalJson(base));
  if (!verifyEd25519Strict(edPkBytes, canonicalBaseBytes, edSigBytes)) {
    throw new Error("密钥束 Ed25519 自签名验证失败");
  }
  if (!verifyMlDsa65(mldsaPkBytes, canonicalBaseBytes, pqSigBytes)) {
    throw new Error("密钥束 ML-DSA-65 自签名验证失败");
  }

  if (obj.pgpFpr !== undefined) {
    if (typeof obj.pgpFpr !== "string" || normalizeFpr(obj.pgpFpr) !== expectedFpr) {
      throw new Error("密钥束 pgpFpr 与账号指纹不匹配");
    }
  }
  const embedded = await parseAndValidatePublicKeyActive(obj.pgp, now);
  if (embedded.fingerprint !== expectedFpr) {
    throw new Error("密钥束内嵌公钥指纹与账号指纹不匹配");
  }

  if (obj.pgpSig !== undefined && obj.pgpSig !== "") {
    if (typeof obj.pgpSig !== "string") {
      throw new Error("密钥束 pgpSig 格式无效");
    }
    const bindingPayload = encoder.encode(
      canonicalJson({
        domain: "pigeon-bundle-pgp-binding-v2",
        v: BUNDLE_VERSION,
        pgpFpr: expectedFpr,
        edPk,
        mldsaPk,
        kemPk,
        xPk,
        gen,
      }),
    );
    const sigOk = await verifyDetachedSignature(embedded.normalizedKey, obj.pgpSig, bindingPayload, now);
    if (!sigOk) {
      throw new Error("密钥束 PGP 绑定签名验证失败");
    }
  }

  const hash = await sha256Hex(canonicalJson(parsed));
  const anchor = pqIdentityAnchor({ edPk, mldsaPk });
  const materialHash = computeBundleMaterialHash(obj);
  const certs = extractCanonicalSet(obj.certs);
  const revocations = extractCanonicalSet(obj.revocations);
  return { generation: gen, hash, anchor, materialHash, certs, revocations };
}

function sanitizeDisplayNameText(raw: string, maxChars: number): string {
  const cleaned = raw.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return [...cleaned].slice(0, maxChars).join("");
}

/**
 * 从已存储的 OpenPGP 公钥提取主 User ID 显示名称（与 src/lib/pgp.ts 和 pigeon-room/core/src/auth.ts 对齐）：
 * 保留不含邮箱的 User ID，剥离控制字符并截断至 64 字符；为空或解析失败时回退为指纹末 16 位大写。
 */
export async function extractDisplayNameFromPublicKey(armored: string, fallbackFpr?: string): Promise<string> {
  const fallback = fallbackFpr ? normalizeFpr(fallbackFpr).slice(-16).toUpperCase() : "";
  try {
    const key = await openpgp.readKey({ armoredKey: armored.trim() });
    const raw = (key.getUserIDs()[0] ?? "").trim();
    const keyFallback = fallback || normalizeFpr(key.getFingerprint()).slice(-16).toUpperCase();
    if (!raw) return keyFallback;
    const lt = raw.indexOf("<");
    const gt = raw.lastIndexOf(">");
    let candidate = raw;
    if (lt >= 0 && gt > lt) {
      const before = raw.slice(0, lt).trim();
      const lp = before.indexOf("(");
      const rp = before.lastIndexOf(")");
      candidate = lp >= 0 && rp > lp ? before.slice(0, lp).trim() : before;
      if (!candidate) candidate = raw.slice(lt + 1, gt).trim();
    } else if (raw.endsWith(")")) {
      const lp = raw.indexOf("(");
      if (lp >= 0) {
        const before = raw.slice(0, lp).trim();
        if (before) candidate = before;
      }
    }
    const sanitized = sanitizeDisplayNameText(candidate, 64);
    return sanitized || keyFallback;
  } catch {
    return fallback;
  }
}

export interface DirectoryKeyMeta {
  name: string;
  revoked: boolean;
  primaryExpiresAtMs: number | null;
  recheckAtMs: number | null;
  invalid: boolean;
}

/**
 * 解析并校验目录候选账号的 OpenPGP 公钥元数据与活性：
 * - 复用 parseAndValidatePublicKeyActive 严格执行单证书帧边界、CRC-24、私钥拒绝与活性校验（P2-4）
 * - 区分主钥硬过期 primaryExpiresAtMs 与最早签名子钥过期重检边界 recheckAtMs（P2-3），
 *   使签名子钥到期但主钥仍可签名时能自动重检，确保热缓存与冷缓存一致。
 */
export async function inspectDirectoryKeyMeta(
  armored: string,
  expectedFpr: string,
  now: Date = new Date(),
): Promise<DirectoryKeyMeta> {
  const normExpected = normalizeFpr(expectedFpr);
  const fallback = normExpected.slice(-16).toUpperCase();
  try {
    const parsed = await parseAndValidatePublicKeyActive(armored, now);
    if (parsed.fingerprint !== normExpected) {
      return { name: fallback, revoked: false, primaryExpiresAtMs: null, recheckAtMs: null, invalid: true };
    }
    const { key } = parsed;
    const name = await extractDisplayNameFromPublicKey(parsed.normalizedKey, normExpected);
    let primaryExpiresAtMs: number | null = null;
    const primaryExp = await key.getExpirationTime(undefined, undefined);
    if (primaryExp instanceof Date) {
      primaryExpiresAtMs = primaryExp.getTime();
    }
    const nowMs = now.getTime();
    let recheckAtMs: number | null = null;
    for (const sub of key.getSubkeys()) {
      try {
        const subExp = await sub.getExpirationTime();
        if (subExp instanceof Date) {
          const t = subExp.getTime();
          if (t > nowMs && (recheckAtMs === null || t < recheckAtMs)) {
            recheckAtMs = t;
          }
        }
      } catch {
        // 忽略单个异常子钥的到期读取
      }
    }
    return { name, revoked: false, primaryExpiresAtMs, recheckAtMs, invalid: false };
  } catch (err) {
    // 尝试区分主钥已吊销/已过期，其余结构错误一律按 invalid 排除
    const msg = err instanceof Error ? err.message : "";
    const revoked = /吊销/.test(msg);
    let primaryExpiresAtMs: number | null = null;
    if (/已过期/.test(msg)) {
      primaryExpiresAtMs = now.getTime();
    }
    return {
      name: fallback,
      revoked,
      primaryExpiresAtMs,
      recheckAtMs: null,
      invalid: !revoked && primaryExpiresAtMs === null,
    };
  }
}
