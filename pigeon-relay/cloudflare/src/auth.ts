// 密码学鉴权工具：常量时间口令比较、严格规范 Base64、单块 OpenPGP 公钥生命周期校验、分离签名与 BundleV2 交叉验签
import * as openpgp from "openpgp";
import { isValidFpr, normalizeFpr } from "./config.js";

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
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`);
  return `{${entries.join(",")}}`;
}

/** 严格校验注册/认证携带的 BundleV2（64 KiB 上限、禁私钥、校验 v===2 与 pgpFpr/内嵌公钥指纹，若有 pgpSig 则验绑定签名） */
export async function validateBundle(
  rawBundle: string,
  expectedFpr: string,
  now: Date = new Date(),
): Promise<void> {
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
  if (obj.v !== 2) {
    throw new Error("密钥束版本必须为 2");
  }
  if (typeof obj.pgp !== "string" || !obj.pgp.trim()) {
    throw new Error("密钥束缺少内嵌 PGP 公钥");
  }
  if (obj.pgpFpr !== undefined && obj.pgpFpr !== null) {
    if (typeof obj.pgpFpr !== "string" || normalizeFpr(obj.pgpFpr) !== expectedFpr) {
      throw new Error("密钥束 pgpFpr 与账号指纹不匹配");
    }
  }
  const embedded = await parseAndValidatePublicKeyActive(obj.pgp, now);
  if (embedded.fingerprint !== expectedFpr) {
    throw new Error("密钥束内嵌公钥指纹与账号指纹不匹配");
  }

  if (obj.pgpSig !== undefined && obj.pgpSig !== null && obj.pgpSig !== "") {
    if (typeof obj.pgpSig !== "string") {
      throw new Error("密钥束 pgpSig 格式无效");
    }
    const edPk = obj.edPk;
    const mldsaPk = obj.mldsaPk;
    const kemPk = obj.kemPk;
    const xPk = obj.xPk;
    if (
      typeof edPk !== "string" ||
      typeof mldsaPk !== "string" ||
      typeof kemPk !== "string" ||
      typeof xPk !== "string"
    ) {
      throw new Error("密钥束缺少绑定签名所需的抗量子公钥字段");
    }
    const gen = obj.gen === undefined ? 1 : obj.gen;
    if (typeof gen !== "number" || !Number.isSafeInteger(gen) || gen < 1) {
      throw new Error("密钥束 gen 代次无效");
    }
    const bindingPayload = encoder.encode(
      canonicalJson({
        domain: "pigeon-bundle-pgp-binding-v2",
        v: 2,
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
}
