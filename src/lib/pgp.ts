// OpenPGP 椭圆曲线密码学服务：
// - Tauri 桌面/移动端（存在 __TAURI_INTERNALS__.invoke）：全部运算经由纯 Rust `pigeon-core`（rPGP）执行，
//   解锁后的私钥与待提交私钥材料严格驻留 Rust 进程内存（PgpSessionStore），永不以可用明文私钥跨越 IPC 进入 WebView JS，
//   且通过渲染进程握手、单调锁定代次、会话修订号、提交令牌定向撤销与 fail-closed IPC 防止竞态与静默降级。
// - Web / PWA / 非 Tauri 环境：透明使用 openpgp.js v6，且与原生侧保持一致的 Binary UTF-8 帧格式、锁定代次与 P0-01 异常分类语义。
import { invoke } from "@tauri-apps/api/core";
import type { Key, PrivateKey } from "openpgp";

// 原生桥接不需要 Web 实现。浏览器仅在进入 Web 分支时加载，离线启动由 SW 预缓存同一构建的分包。
const loadWebPgp = () => import("./webPgp");

export type CurveId = "curve25519" | "p256";

/** 原生模式下驻留于 Rust 的待提交私钥不透明句柄前缀（绝不含私钥正文） */
export const PENDING_KEY_HANDLE_PREFIX = "__PIGEON_PGP_HANDLE__:";
/** 原生模式下代表已持久化至本地 SQLite 的身份私钥非敏感占位引用 */
export const STORED_KEY_SENTINEL = "__PIGEON_PGP_STORED__";

/** 检测是否运行在 Tauri 2 原生核心桥接环境（与 bundle.ts / wipeProtection.ts 保持一致） */
export function hasNativeCoreBridge(): boolean {
  if (typeof window === "undefined") return false;
  const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: unknown } }).__TAURI_INTERNALS__;
  return typeof internals?.invoke === "function";
}

/** 专用于精确区分“口令不匹配”与“数据库/密钥损坏/系统 I/O 异常”（P0-01） */
export class PassphraseMismatchError extends Error {
  constructor(message = "口令错误") {
    super(message);
    this.name = "PassphraseMismatchError";
  }
}

export function isPassphraseMismatchError(err: unknown): boolean {
  return err instanceof PassphraseMismatchError || (err instanceof Error && err.name === "PassphraseMismatchError");
}

/** 主口令已通过独立证明或 PQ 密钥环验证，但本机 PGP 私钥包受损无法解密时抛出（严禁计入输错次数或触发重置，P0-01） */
export class KeyringCorruptedError extends Error {
  constructor(message = "主口令验证通过，但本地私钥数据已损坏，无法解密（未计入输错次数）") {
    super(message);
    this.name = "KeyringCorruptedError";
  }
}

export function isKeyringCorruptedError(err: unknown): boolean {
  return err instanceof KeyringCorruptedError || (err instanceof Error && err.name === "KeyringCorruptedError");
}

/** 解锁/提交异步等待期间会话已被锁定或重载时抛出，严禁误归类为口令不匹配或触发计数（A01） */
export class StaleUnlockSessionError extends Error {
  constructor(message = "会话已锁定或已变更，已中止过期的解锁操作") {
    super(message);
    this.name = "StaleUnlockSessionError";
  }
}

export function isStaleUnlockSessionError(err: unknown): boolean {
  return err instanceof StaleUnlockSessionError || (err instanceof Error && err.name === "StaleUnlockSessionError");
}

/** openpgp.js 6.x 的 KeyID 只带原始字节，转成大写十六进制 */
function keyIdHex(kid: unknown): string | null {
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

export interface KeyInfo {
  fingerprint: string;
  name: string;
  email: string;
  keyId: string;
}

/** 未提交的局部解密私钥句柄：原生端仅持有不透明 handleId + 渲染进程标识 + 锁定代次与顺序号，绝不含私钥材料 */
export type LocalPgpKeyHandle =
  | {
      kind: "native";
      handleId: string;
      fingerprint: string;
      lockGen: number;
      stageSeq: number;
      rendererId: string;
    }
  | { kind: "web"; key: PrivateKey; fingerprint: string; lockGen: number };

// ---------- 严格 Base64 与原生 IPC 响应校验工具（fail-closed, A02, A11） ----------

const FPR_HEX_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const KEY_ID_HEX_RE = /^[0-9A-F]{16}$/;
const SAFETY_NUM_RE = /^(\d{5} ){11}\d{5}$/;

function isNonNegativeSafeInt(raw: unknown): raw is number {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0;
}

function assertOpaquePendingKeyHandle(raw: unknown, label: string): string {
  if (
    typeof raw !== "string" ||
    !raw.startsWith(PENDING_KEY_HANDLE_PREFIX) ||
    raw.length <= PENDING_KEY_HANDLE_PREFIX.length ||
    /BEGIN PGP PRIVATE KEY/i.test(raw)
  ) {
    throw new Error(`原生 OpenPGP 返回了非法的 ${label}（禁止跨越 IPC 暴露私钥正文）`);
  }
  return raw;
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

const MAX_PGP_MESSAGE_BYTES = 32 * 1024 * 1024;
const MAX_PGP_SIG_BYTES = 256 * 1024;
const MAX_PGP_ARMOR_BYTES = 2 * 1024 * 1024;
const MAX_PGP_BINARY_KEY_BYTES = 2 * 1024 * 1024;

function decodeStrictB64Core(
  raw: string,
  label: string,
  maxDecodedBytes: number,
  allowEmpty = false,
): Uint8Array {
  if (raw.length === 0) {
    if (allowEmpty) return new Uint8Array(0);
    throw new Error(`${label}为空`);
  }
  // R2-P2-03: Preflight encoded length BEFORE regex or atob allocation
  const maxEncodedChars = Math.ceil(maxDecodedBytes / 3) * 4;
  if (raw.length > maxEncodedChars) {
    throw new Error(`${label} Base64 超过长度上限`);
  }
  if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    throw new Error(`${label}包含非规范 Base64 内容`);
  }
  const padCount = raw.endsWith("==") ? 2 : raw.endsWith("=") ? 1 : 0;
  const expectedDecodedLen = (raw.length / 4) * 3 - padCount;
  if (expectedDecodedLen > maxDecodedBytes) {
    throw new Error(`${label}解码字节长度超过上限`);
  }
  let bin: string;
  try {
    bin = atob(raw);
  } catch {
    throw new Error(`${label} Base64 无法解码`);
  }
  if (bin.length > maxDecodedBytes) {
    throw new Error(`${label}解码字节长度超过上限`);
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (bytesToB64(out) !== raw) {
    throw new Error(`${label}包含非规范填充的 Base64`);
  }
  return out;
}

function decodeStrictB64Bounded(
  raw: unknown,
  label: string,
  maxDecodedBytes: number,
  allowEmpty = false,
): Uint8Array {
  if (typeof raw !== "string") {
    throw new Error(`原生 OpenPGP 返回了非字符串的 ${label}`);
  }
  return decodeStrictB64Core(raw, `原生 OpenPGP 返回的 ${label}`, maxDecodedBytes, allowEmpty);
}

function parseStrictNonEmptyB64String(
  raw: unknown,
  label: string,
  maxDecodedBytes = MAX_PGP_SIG_BYTES,
): string {
  decodeStrictB64Bounded(raw, label, maxDecodedBytes, false);
  return raw as string;
}

const OPENPGP_CRC24_INIT = 0xb704ce;
const OPENPGP_CRC24_POLY = 0x1864cfb;

function computeOpenPgpCrc24(bytes: Uint8Array): number {
  let crc = OPENPGP_CRC24_INIT;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 16;
    for (let bit = 0; bit < 8; bit++) {
      crc <<= 1;
      if ((crc & 0x1000000) !== 0) {
        crc ^= OPENPGP_CRC24_POLY;
      }
    }
  }
  return crc & 0xffffff;
}

/**
 * R2-P1-06 & R5-P1-01: 与 Rust `dearmor_strict` + `parse_*_from_bytes_strict` 完全对齐的
 * Web 端单块 ASCII Armor + 原始二进制数据包流严格校验器。
 * - 强制单块外层信封、严格头部/空行/Base64 正文与可选 RFC 4880 CRC-24（同时兼容 RFC 9580 v6 省略 CRC-24）
 * - 解码后走 `walkRawOpenPgpKeyPackets`，强制零保留标签 0、零截断/不定长包、完整消费全部字节
 * - 强制私钥仅含 1 个主私钥包（tag 5）且 0 个主公钥包（tag 6）；公钥仅含 1 个主公钥包（tag 6）且 0 个私钥包（tag 5/7）
 */
function validateArmoredKeyPacketsStrict(
  armored: string,
  expectedKind: "public" | "private",
): Uint8Array {
  const kindLabel = expectedKind === "private" ? "私钥" : "公钥";
  if (typeof armored !== "string") {
    throw new Error(`${kindLabel}数据必须为字符串`);
  }
  if (new TextEncoder().encode(armored).byteLength > MAX_PGP_ARMOR_BYTES) {
    throw new Error("ASCII Armor 数据超过长度上限");
  }
  if (expectedKind === "public" && /BEGIN PGP PRIVATE KEY BLOCK/i.test(armored)) {
    throw new Error("检测到私钥块，请仅提供公钥");
  }
  if (expectedKind === "private" && /BEGIN PGP PUBLIC KEY BLOCK/i.test(armored)) {
    throw new Error("检测到公钥块，请提供私钥");
  }
  const trimmed = armored.trim();
  if (!trimmed) {
    throw new Error("ASCII Armor 数据为空");
  }
  const header =
    expectedKind === "private"
      ? "-----BEGIN PGP PRIVATE KEY BLOCK-----"
      : "-----BEGIN PGP PUBLIC KEY BLOCK-----";
  const footer =
    expectedKind === "private"
      ? "-----END PGP PRIVATE KEY BLOCK-----"
      : "-----END PGP PUBLIC KEY BLOCK-----";
  if (!trimmed.startsWith(header)) {
    throw new Error(`ASCII Armor 头部不匹配或含前置非空白内容（预期 ${header}）`);
  }
  const afterHeader = trimmed.slice(header.length);
  let headerEolLen: number;
  if (afterHeader.startsWith("\r\n")) {
    headerEolLen = 2;
  } else if (afterHeader.startsWith("\n")) {
    headerEolLen = 1;
  } else {
    throw new Error("ASCII Armor 头部行尾包含非法附加字符");
  }
  if (afterHeader.includes("-----BEGIN ")) {
    throw new Error("检测到多个拼接的 ASCII Armor 块，请仅提供单个密钥");
  }
  const footerPos = afterHeader.indexOf(footer);
  if (footerPos < 0) {
    throw new Error(`ASCII Armor 缺少匹配的尾部标记 (${footer})`);
  }
  if (footerPos < headerEolLen || afterHeader[footerPos - 1] !== "\n") {
    throw new Error("ASCII Armor 尾部标记前缺少换行符");
  }
  const afterFooter = afterHeader.slice(footerPos + footer.length);
  if (afterFooter.trim().length > 0) {
    throw new Error("ASCII Armor 尾部后存在非法附加内容");
  }

  let bodyRegion = afterHeader.slice(headerEolLen, footerPos);
  if (bodyRegion.length === 0) {
    throw new Error("ASCII Armor 主体为空");
  }
  bodyRegion = bodyRegion.endsWith("\r\n") ? bodyRegion.slice(0, -2) : bodyRegion.slice(0, -1);

  const rawLines = bodyRegion.split("\n");
  let phase: "headers" | "body" | "after_crc" = "headers";
  const b64Chunks: string[] = [];
  let crcLine: string | null = null;

  for (const rawLine of rawLines) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.includes("\r")) {
      throw new Error("ASCII Armor 包含非法孤立回车符");
    }
    if (phase === "headers") {
      if (/^[ \t]*$/.test(line)) {
        phase = "body";
      } else if (/^[A-Za-z0-9_-]+:(?:[ \t].*)?$/.test(line)) {
        // 标准 RFC 4880/9580 Armor 头部键值行
      } else {
        throw new Error("ASCII Armor 头部格式无效或缺少分隔空行");
      }
    } else if (phase === "body") {
      const clean = line.replace(/[ \t]+$/, "");
      if (clean.startsWith("=")) {
        if (b64Chunks.length === 0) {
          throw new Error("ASCII Armor 在正文之前出现校验行");
        }
        if (!/^=[A-Za-z0-9+/]{4}$/.test(clean)) {
          throw new Error("ASCII Armor CRC-24 校验行格式无效");
        }
        crcLine = clean;
        phase = "after_crc";
      } else if (clean.length === 0) {
        throw new Error("ASCII Armor 正文中包含非法空行");
      } else if (/^[A-Za-z0-9+/=]+$/.test(clean)) {
        b64Chunks.push(clean);
      } else {
        throw new Error("ASCII Armor 正文包含非法 Base64 字符");
      }
    } else {
      throw new Error("ASCII Armor 校验行后存在非法附加内容");
    }
  }

  if (phase === "headers" || b64Chunks.length === 0) {
    throw new Error("ASCII Armor 主体为空");
  }

  const decoded = decodeStrictB64Core(
    b64Chunks.join(""),
    `ASCII Armor ${kindLabel}正文`,
    MAX_PGP_BINARY_KEY_BYTES,
    false,
  );
  if (crcLine !== null) {
    const crc = computeOpenPgpCrc24(decoded);
    const expectedCrcB64 = bytesToB64(
      new Uint8Array([(crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff]),
    );
    if (crcLine.slice(1) !== expectedCrcB64) {
      throw new Error("ASCII Armor CRC-24 校验和不匹配，密钥数据已损坏");
    }
  }

  const tags = walkRawOpenPgpKeyPackets(decoded);
  if (expectedKind === "private") {
    if (tags.some((t) => t === 6)) {
      throw new Error("检测到公钥数据包，请仅提供单个私钥");
    }
    if (tags[0] !== 5 || tags.filter((t) => t === 5).length !== 1) {
      throw new Error("检测到多个拼接或非法的私钥数据包，请仅提供单个私钥");
    }
  } else {
    if (tags.some((t) => t === 5 || t === 7)) {
      throw new Error("检测到私钥数据包，请仅提供单个公钥");
    }
    if (tags[0] !== 6 || tags.filter((t) => t === 6).length !== 1) {
      throw new Error("检测到多个拼接或非法的公钥数据包，请仅提供单个公钥");
    }
  }
  return decoded;
}

async function readStrictWebPublicKey(armored: string, label = "公钥"): Promise<Key> {
  validateArmoredKeyPacketsStrict(armored, "public");
  const trimmed = armored.trim();
  const openpgp = await loadWebPgp();
  const keys = await openpgp.readKeys({ armoredKeys: trimmed });
  if (keys.length !== 1) {
    throw new Error(`检测到多个拼接或非法的${label}，请仅提供单个公钥`);
  }
  const key = keys[0];
  if (key.isPrivate()) {
    throw new Error(`检测到私钥，请仅提供${label}`);
  }
  return key;
}

async function readStrictWebPrivateKey(
  armored: string,
  requireBoundEncryptionSubkey = false,
): Promise<PrivateKey> {
  validateArmoredKeyPacketsStrict(armored, "private");
  const trimmed = armored.trim();
  const openpgp = await loadWebPgp();
  const keys = await openpgp.readPrivateKeys({ armoredKeys: trimmed });
  if (keys.length !== 1) {
    throw new Error("检测到多个拼接或非法的私钥，请仅提供单个私钥");
  }
  const key = keys[0];
  if (requireBoundEncryptionSubkey) {
    await assertWebKeyHasBoundEncryptionSubkey(key);
  }
  return key;
}

/** R2-P1-06: 与 Rust validate_identity_has_bound_encryption_subkey 一致的 Web 端绑定加密子密钥校验 */
async function assertWebKeyHasBoundEncryptionSubkey(key: PrivateKey): Promise<void> {
  try {
    // 传入 date = null 检查加密子密钥存在性、有效绑定自签名与未吊销状态，与 Rust 保持一致
    await key.getEncryptionKey(undefined, null);
  } catch {
    throw new Error("私钥缺少有效的已绑定加密子密钥，无法用于端到端解密");
  }
}

/**
 * R3-P1-01: 与 Rust `walk_raw_key_packets` 对齐的 RFC 4880/9580 二进制 OpenPGP 包帧遍历器。
 * 强制完整消费全部字节，拒绝空输入、超限输入、非法包头、截断包、分片/不定长密钥包以及尾部多余字节。
 */
function walkRawOpenPgpKeyPackets(bytes: Uint8Array): number[] {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new Error("二进制 OpenPGP 密钥数据为空");
  }
  if (bytes.byteLength > MAX_PGP_BINARY_KEY_BYTES) {
    throw new Error("二进制 OpenPGP 密钥数据超过长度上限");
  }
  const tags: number[] = [];
  let pos = 0;
  while (pos < bytes.byteLength) {
    const first = bytes[pos++];
    if ((first & 0x80) === 0) {
      throw new Error("OpenPGP 数据包头标记位无效");
    }
    let tag: number;
    let bodyLen: number;
    if ((first & 0x40) !== 0) {
      // 新格式数据包（RFC 4880/9580 §4.2.2）
      tag = first & 0x3f;
      if (pos >= bytes.byteLength) {
        throw new Error("OpenPGP 新格式包长度被截断");
      }
      const b0 = bytes[pos++];
      if (b0 < 192) {
        bodyLen = b0;
      } else if (b0 <= 223) {
        if (pos >= bytes.byteLength) {
          throw new Error("OpenPGP 两字节包长度被截断");
        }
        const b1 = bytes[pos++];
        bodyLen = ((b0 - 192) << 8) + b1 + 192;
      } else if (b0 === 255) {
        if (pos + 4 > bytes.byteLength) {
          throw new Error("OpenPGP 五字节包长度被截断");
        }
        bodyLen =
          (((bytes[pos] << 24) >>> 0) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
        pos += 4;
      } else {
        throw new Error("密钥包不支持分片长度编码");
      }
    } else {
      // 旧格式数据包（RFC 4880 §4.2.1）
      tag = (first >> 2) & 0x0f;
      const lenType = first & 0x03;
      if (lenType === 0) {
        if (pos >= bytes.byteLength) {
          throw new Error("OpenPGP 旧格式一字节包长度被截断");
        }
        bodyLen = bytes[pos++];
      } else if (lenType === 1) {
        if (pos + 2 > bytes.byteLength) {
          throw new Error("OpenPGP 旧格式两字节包长度被截断");
        }
        bodyLen = (bytes[pos] << 8) | bytes[pos + 1];
        pos += 2;
      } else if (lenType === 2) {
        if (pos + 4 > bytes.byteLength) {
          throw new Error("OpenPGP 旧格式四字节包长度被截断");
        }
        bodyLen =
          (((bytes[pos] << 24) >>> 0) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
        pos += 4;
      } else {
        throw new Error("密钥包不支持不定长旧格式编码");
      }
    }
    if (tag === 0) {
      throw new Error("OpenPGP 数据包标签 0 为保留值，禁止出现在密钥流中");
    }
    if (bodyLen > bytes.byteLength - pos) {
      throw new Error("OpenPGP 数据包主体长度越界或被截断");
    }
    pos += bodyLen;
    tags.push(tag);
  }
  return tags;
}

function assertNativeKeys(obj: Record<string, unknown>, keys: readonly string[]): void {
  if (Object.keys(obj).length !== keys.length || keys.some((key) => !Object.prototype.hasOwnProperty.call(obj, key))) {
    throw new Error("原生 OpenPGP 响应缺少字段或包含未知字段");
  }
}

function assertLowerFingerprint(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !FPR_HEX_RE.test(raw)) {
    throw new Error(`原生 OpenPGP 返回了无效的 ${label}`);
  }
  return raw;
}

function assertUpperKeyId(raw: unknown, label: string): string {
  if (typeof raw !== "string" || !KEY_ID_HEX_RE.test(raw)) {
    throw new Error(`原生 OpenPGP 返回了无效的 ${label}`);
  }
  return raw;
}

/** 严格互斥标签 + 字段白名单校验（A11, R2-P2-02）：拒绝任意未知附加字段、矛盾字段或缺失字段 */
function parseNativeUnlockOutcome<T>(
  raw: unknown,
  validateValue: (value: unknown) => T,
  label: string,
): T {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`原生 OpenPGP 返回了无效的 ${label} 响应格式`);
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (obj.status === "ok") {
    if (keys.length !== 2 || !("value" in obj) || "reason" in obj) {
      throw new Error(`原生 OpenPGP 返回了矛盾或包含未知字段的 ${label} 成功响应结构`);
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
      throw new Error(`原生 OpenPGP 返回了损坏或包含未知字段的 ${label} 口令不匹配响应`);
    }
    throw new PassphraseMismatchError(obj.reason);
  }
  if (obj.status === "corrupted") {
    if (
      keys.length !== 2 ||
      !("reason" in obj) ||
      "value" in obj ||
      typeof obj.reason !== "string" ||
      obj.reason.length === 0
    ) {
      throw new Error(`原生 OpenPGP 返回了损坏或包含未知字段的 ${label} 异常响应`);
    }
    // P0-01: 损坏或畸形私钥必须抛出普通 Error，严禁误归类为 PassphraseMismatchError
    throw new Error(obj.reason);
  }
  throw new Error(`原生 OpenPGP 返回了未知或损坏的 ${label} 状态`);
}

// ---------- 私钥会话状态（原生模式仅存非敏感元数据与单调代次/修订号；Web 模式驻留内存） ----------

let nativeRendererId: string | null = null;
let initSessionPromise: Promise<string> | null = null;
let unlockedWebPrivate: PrivateKey | null = null;
let unlockedNative = false;
let unlockedNativeLockGen = -1;
let unlockedNativeSessionRev = -1;
let unlockedFingerprint = "";
/** 单调递增的显式锁定/重载次数，用于检测 await 期间是否发生过 lockIdentity() 或重置 */
let clientLockSeq = 0;
/** 单调递增的锁定代次，与 Rust PgpSessionStore.min_valid_gen 对齐 */
let clientLockGen = 0;
/** 与 Rust PgpSessionStore.session_rev 对齐的单调会话修订号（A09, A10） */
let clientSessionRev = 0;
/** 与 Rust PqSessionStore.session_rev 对齐的单调 PQ 会话修订号（Phase 4） */
let clientPqSessionRev = 0;
/** 后端锁定或定向撤销 IPC 失败时置位，fail-closed 拒绝所有新操作直至确认同步（A04） */
let unsyncedLock = false;
/** 串行化排队中的 core_pgp_lock 链（已吸收拒绝以免同步 lockIdentity 触发未捕获异常） */
let pendingLockPromise: Promise<void> = Promise.resolve();
/** 最近一次 core_pgp_lock 的原始 Promise（供 lockIdentityAsync 显式等待并传播错误） */
let lastLockTask: Promise<void> = Promise.resolve();
/** 串行化 commit 队列，防止同代次并发乱序提交（A09） */
let pendingCommitPromise: Promise<void> = Promise.resolve();
let commitCounter = 0;
let stageRequestCounter = 0;
/** 本地已显式释放的暂存句柄集合，防止在途签名/加密在句柄释放后仍交付结果（R2-P1-05） */
const discardedNativeHandles = new Set<string>();

type SessionSyncEvent = "init" | "lock" | "reset";
const sessionSyncListeners = new Set<(event: SessionSyncEvent) => void>();

function notifySessionSyncListeners(event: SessionSyncEvent): void {
  for (const fn of sessionSyncListeners) {
    try {
      fn(event);
    } catch {
      // 忽略单个监听异常，确保所有会话缓存同步清除
    }
  }
}

/** 供 pqSession.ts 订阅统一会话生命周期事件（init / lock / reset），确保双存储本地缓存严格同步清除 */
export function registerSessionSyncListener(listener: (event: SessionSyncEvent) => void): () => void {
  sessionSyncListeners.add(listener);
  return () => {
    sessionSyncListeners.delete(listener);
  };
}

/** 供 pqSession.ts 读取权威共享的渲染会话标识、锁定代次与 PQ 修订号 */
export function getNativeSessionSyncState(): {
  rendererId: string | null;
  lockGen: number;
  lockSeq: number;
  unsyncedLock: boolean;
  pqSessionRev: number;
} {
  return {
    rendererId: nativeRendererId,
    lockGen: clientLockGen,
    lockSeq: clientLockSeq,
    unsyncedLock,
    pqSessionRev: clientPqSessionRev,
  };
}

export async function ensureNativeSessionReadyForPq(): Promise<string> {
  return ensureNativeRendererReady();
}

export async function awaitNativePendingLock(): Promise<void> {
  await pendingLockPromise;
}

export function updateClientPqSessionRev(nextRev: number): void {
  if (isNonNegativeSafeInt(nextRev) && nextRev > clientPqSessionRev) {
    clientPqSessionRev = nextRev;
  }
}

export function markNativeSessionUnsyncedForRenderer(rid: string): void {
  if (nativeRendererId === rid) {
    unsyncedLock = true;
  }
}

export interface ActiveSessionSnapshot {
  rendererId: string;
  lockGen: number;
  sessionRev: number;
  startSeq: number;
}

function clearLocalUnlockedCache(): void {
  unlockedWebPrivate = null;
  unlockedNative = false;
  unlockedNativeLockGen = -1;
  unlockedNativeSessionRev = -1;
  unlockedFingerprint = "";
}

/**
 * 与原生 Rust PgpSessionStore 执行显式会话握手（A08）：
 * 每次渲染进程加载或强制重同步时获取全新的 `rendererId`、权威 `floor` 与 `sessionRev`，
 * 原子清除上一次渲染进程遗留的所有活动/暂存/待提交密钥。
 */
export async function initNativeSession(force = false): Promise<void> {
  if (!hasNativeCoreBridge()) {
    nativeRendererId = null;
    initSessionPromise = null;
    unsyncedLock = false;
    clientPqSessionRev = 0;
    clientLockSeq += 1;
    clearLocalUnlockedCache();
    notifySessionSyncListeners("init");
    return;
  }
  if (!force && nativeRendererId && !unsyncedLock) {
    return;
  }
  if (!force && initSessionPromise) {
    await initSessionPromise;
    return;
  }
  const run = (async () => {
    const raw = await invoke<unknown>("core_pgp_init_session", {});
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 OpenPGP 返回了无效的会话初始化结果");
    }
    const obj = raw as Record<string, unknown>;
    assertNativeKeys(obj, ["rendererId", "floor", "sessionRev", "pqSessionRev"]);
    if (
      typeof obj.rendererId !== "string" ||
      obj.rendererId.length === 0 ||
      !isNonNegativeSafeInt(obj.floor) ||
      !isNonNegativeSafeInt(obj.sessionRev) ||
      !isNonNegativeSafeInt(obj.pqSessionRev) || obj.pqSessionRev < 1
    ) {
      throw new Error("原生 OpenPGP 返回了损坏的会话初始化字段");
    }
    clientLockSeq += 1;
    clearLocalUnlockedCache();
    discardedNativeHandles.clear();
    nativeRendererId = obj.rendererId;
    clientLockGen = Math.max(clientLockGen, obj.floor);
    clientSessionRev = obj.sessionRev;
    clientPqSessionRev = obj.pqSessionRev;
    unsyncedLock = false;
    notifySessionSyncListeners("init");
    return obj.rendererId;
  })();
  initSessionPromise = run;
  try {
    await run;
  } finally {
    if (initSessionPromise === run) {
      initSessionPromise = null;
    }
  }
}

async function ensureNativeRendererReady(): Promise<string> {
  if (unsyncedLock) {
    throw new Error("原生私钥锁定尚未与后端完成同步，请先重新锁定或重载会话");
  }
  if (!nativeRendererId) {
    await initNativeSession(false);
  }
  if (unsyncedLock || !nativeRendererId) {
    throw new Error("原生私钥会话未就绪或处于未同步锁定状态");
  }
  return nativeRendererId;
}

/** 供存储层在 wipe_all / secure_shred_all 返回新权威锁定代次与修订号（或部分清理已撤销 PGP/PQ）后同步本地状态（A03, A08, Phase 4） */
export function syncNativeFloorFromReset(
  authoritativeFloor?: number,
  authoritativeSessionRev?: number,
  authoritativePqSessionRev?: number,
): void {
  clientLockSeq += 1;
  clearLocalUnlockedCache();
  discardedNativeHandles.clear();
  if (typeof authoritativeFloor === "number" && Number.isSafeInteger(authoritativeFloor) && authoritativeFloor > 0) {
    clientLockGen = Math.max(clientLockGen, authoritativeFloor);
    if (
      typeof authoritativeSessionRev === "number" &&
      Number.isSafeInteger(authoritativeSessionRev) &&
      authoritativeSessionRev >= 0
    ) {
      clientSessionRev = Math.max(clientSessionRev, authoritativeSessionRev);
    }
    if (
      typeof authoritativePqSessionRev === "number" &&
      Number.isSafeInteger(authoritativePqSessionRev) &&
      authoritativePqSessionRev >= 0
    ) {
      clientPqSessionRev = Math.max(clientPqSessionRev, authoritativePqSessionRev);
    }
    unsyncedLock = false;
  } else {
    clientLockGen += 1;
  }
  notifySessionSyncListeners("reset");
}

export function isUnlocked(): boolean {
  if (hasNativeCoreBridge()) {
    return (
      !unsyncedLock &&
      nativeRendererId !== null &&
      unlockedNative &&
      unlockedNativeLockGen === clientLockGen &&
      unlockedNativeSessionRev === clientSessionRev
    );
  }
  return unlockedWebPrivate !== null;
}

export function unlockedFpr(): string {
  return isUnlocked() ? unlockedFingerprint : "";
}

export function lockIdentity(): void {
  clientLockSeq += 1;
  clientLockGen += 1;
  const targetGen = clientLockGen;
  clearLocalUnlockedCache();
  discardedNativeHandles.clear();
  notifySessionSyncListeners("lock");

  if (hasNativeCoreBridge()) {
    const task = pendingLockPromise.then(async () => {
      const rid = nativeRendererId;
      if (!rid) {
        if (unsyncedLock) {
          await initNativeSession(true);
        }
        return;
      }
      try {
        const res = await invoke<unknown>("core_pgp_lock", {
          rendererId: rid,
          minValidGen: targetGen,
        });
        if (!res || typeof res !== "object" || Array.isArray(res)) {
          throw new Error("原生 OpenPGP 返回了无效的锁定响应格式");
        }
        const obj = res as Record<string, unknown>;
        assertNativeKeys(obj, ["floor", "sessionRev", "pqSessionRev"]);
        if (
          !isNonNegativeSafeInt(obj.floor) ||
          obj.floor < targetGen ||
          !isNonNegativeSafeInt(obj.sessionRev) ||
          !isNonNegativeSafeInt(obj.pqSessionRev) || obj.pqSessionRev < 1
        ) {
          throw new Error("原生 OpenPGP 返回了无效的锁定代次或修订号");
        }
        if (nativeRendererId === rid) {
          unsyncedLock = false;
          if (obj.sessionRev > clientSessionRev) clientSessionRev = obj.sessionRev;
          if (obj.pqSessionRev > clientPqSessionRev) {
            clientPqSessionRev = obj.pqSessionRev;
          }
          if (!unlockedNative && obj.floor > clientLockGen) {
            clientLockGen = obj.floor;
          }
        }
      } catch (err) {
        // R2-P2-01: 仅当锁定目标仍是当前活动渲染进程时才置位 fail-closed 锁定异常
        if (nativeRendererId === rid) {
          unsyncedLock = true;
        }
        throw err;
      }
    });
    lastLockTask = task;
    // 防止同步调用 lockIdentity() 时产生 unhandledRejection，同时保持 pendingLockPromise 顺序串行
    pendingLockPromise = task.then(
      () => undefined,
      () => undefined,
    );
  } else {
    nativeRendererId = null;
    initSessionPromise = null;
    clientSessionRev = 0;
    clientPqSessionRev = 0;
    unsyncedLock = false;
  }
}

/** 获取当前原生渲染会话与锁定代次绑定（供原子替换工作区提交校验，R2-P1-01） */
export function getNativeSessionBinding(): { rendererId: string; lockGen: number } | null {
  if (!hasNativeCoreBridge() || unsyncedLock || !nativeRendererId) return null;
  return { rendererId: nativeRendererId, lockGen: clientLockGen };
}

/** 捕获当前已解锁活动会话快照（用于原生文件导出对话框打开前防锁屏/切身份，R2-P0-01） */
export function captureActiveSessionGuard(): ActiveSessionSnapshot {
  if (
    !hasNativeCoreBridge() ||
    unsyncedLock ||
    !nativeRendererId ||
    !unlockedNative ||
    unlockedNativeLockGen !== clientLockGen ||
    unlockedNativeSessionRev !== clientSessionRev
  ) {
    throw new Error("私钥未解锁或会话尚未同步，禁止导出私钥");
  }
  return {
    rendererId: nativeRendererId,
    lockGen: unlockedNativeLockGen,
    sessionRev: unlockedNativeSessionRev,
    startSeq: clientLockSeq,
  };
}

/** 原生授权直接导出私钥到绝对路径或 Android content:// URI（全程不回传私钥 Armor 至 JS，R2-P0-01） */
export async function exportIdentityPrivateKeyToPath(
  destPath: string,
  preDialogGuard?: ActiveSessionSnapshot,
): Promise<void> {
  if (!hasNativeCoreBridge()) {
    throw new Error("当前运行环境不支持原生直接路径导出私钥");
  }
  const snap = await requireNativeActiveSession();
  if (
    preDialogGuard &&
    (snap.rendererId !== preDialogGuard.rendererId ||
      snap.lockGen !== preDialogGuard.lockGen ||
      snap.sessionRev !== preDialogGuard.sessionRev ||
      snap.startSeq !== preDialogGuard.startSeq)
  ) {
    throw new StaleUnlockSessionError("选择保存路径期间会话已锁定或变更，私钥导出已中止");
  }
  await invoke<void>("export_identity_private_key_to_path", {
    rendererId: snap.rendererId,
    lockGen: snap.lockGen,
    sessionRev: snap.sessionRev,
    destPath,
  });
  assertNativeActiveUnchanged(snap);
}

/** 异步锁定并等待原生端 core_pgp_lock 完成（失败会显式抛出并置位 fail-closed 锁定状态，A04） */
export async function lockIdentityAsync(): Promise<void> {
  lockIdentity();
  if (hasNativeCoreBridge()) {
    await lastLockTask;
  }
}

async function requireWebUnlocked(): Promise<PrivateKey> {
  if (!unlockedWebPrivate) throw new Error("私钥未解锁，请先输入口令解锁");
  return unlockedWebPrivate;
}

async function requireNativeActiveSession(): Promise<{
  rendererId: string;
  lockGen: number;
  sessionRev: number;
  startSeq: number;
}> {
  if (unsyncedLock) {
    throw new Error("原生私钥锁定尚未与后端完成同步，操作已拒绝");
  }
  const startSeq = clientLockSeq;
  const rid = nativeRendererId;
  if (
    !rid ||
    !unlockedNative ||
    unlockedNativeLockGen !== clientLockGen ||
    unlockedNativeSessionRev !== clientSessionRev
  ) {
    throw new Error("私钥未解锁，请先输入口令解锁");
  }
  const lockGen = unlockedNativeLockGen;
  const sessionRev = unlockedNativeSessionRev;
  await pendingLockPromise;
  if (
    unsyncedLock ||
    clientLockSeq !== startSeq ||
    nativeRendererId !== rid ||
    !unlockedNative ||
    unlockedNativeLockGen !== lockGen ||
    unlockedNativeSessionRev !== sessionRev ||
    lockGen !== clientLockGen ||
    sessionRev !== clientSessionRev
  ) {
    throw new Error("私钥会话已锁定或变更，请重新解锁");
  }
  return { rendererId: rid, lockGen, sessionRev, startSeq };
}

function assertNativeActiveUnchanged(snap: {
  rendererId: string;
  lockGen: number;
  sessionRev: number;
  startSeq: number;
}): void {
  if (
    unsyncedLock ||
    clientLockSeq !== snap.startSeq ||
    nativeRendererId !== snap.rendererId ||
    !unlockedNative ||
    unlockedNativeLockGen !== snap.lockGen ||
    unlockedNativeSessionRev !== snap.sessionRev ||
    snap.lockGen !== clientLockGen ||
    snap.sessionRev !== clientSessionRev
  ) {
    throw new Error("操作期间私钥会话已锁定或变更，结果已丢弃");
  }
}

// ---------- 密钥生成 ----------

export interface GeneratedKey {
  publicKey: string;
  /** 原生模式下为不透明句柄 `__PIGEON_PGP_HANDLE__:<id>`，Web 模式下为 ASCII Armored 私钥 */
  privateKey: string;
  fingerprint: string;
}

export async function generateIdentity(opts: {
  name: string;
  email: string;
  passphrase?: string;
  curve?: CurveId;
}): Promise<GeneratedKey> {
  const curve: CurveId = opts.curve === "p256" ? "p256" : "curve25519";
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("密钥生成期间会话已被锁定");
    }
    const gen = clientLockGen;
    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_generate_identity", {
        rendererId,
        lockGen: gen,
        name: opts.name,
        email: opts.email,
        passphrase: opts.passphrase || null,
        curve,
      });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("密钥生成期间会话已被锁定");
      }
      throw err;
    }
    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        const pk = (raw as Record<string, unknown>).privateKey;
        if (typeof pk === "string" && pk.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
          await invoke("core_pgp_discard_pending_key", { rendererId, keyHandle: pk }).catch(() => {});
        }
      }
      throw new StaleUnlockSessionError("密钥生成期间会话已被锁定");
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 OpenPGP 返回了无效的密钥生成结果");
    }
    const obj = raw as Record<string, unknown>;
    assertNativeKeys(obj, ["publicKey", "privateKey", "fingerprint"]);
    if (typeof obj.publicKey !== "string" || !obj.publicKey.includes("BEGIN PGP PUBLIC KEY BLOCK")) {
      throw new Error("原生 OpenPGP 返回了损坏的公钥文本");
    }
    const privateKeyHandle = assertOpaquePendingKeyHandle(obj.privateKey, "生成私钥句柄");
    const fingerprint = assertLowerFingerprint(obj.fingerprint, "生成密钥指纹");
    return { publicKey: obj.publicKey, privateKey: privateKeyHandle, fingerprint };
  }

  // openpgp.js 6.x：type 'curve25519' 生成现代 Ed25519(签名)+X25519(加密) 密钥对
  const params =
    curve === "p256"
      ? { type: "ecc" as const, curve: "nistP256" as const }
      : { type: "curve25519" as const };
  const openpgp = await loadWebPgp();
  const { privateKey, publicKey } = await openpgp.generateKey({
    ...params,
    userIDs: [{ name: opts.name, email: opts.email }],
    passphrase: opts.passphrase || undefined,
    format: "armored",
  });
  const key = await openpgp.readKey({ armoredKey: publicKey });
  return { publicKey, privateKey, fingerprint: key.getFingerprint().toLowerCase() };
}

/** 释放原生端待提交的临时私钥不透明句柄（幂等安全，A02） */
export async function discardPendingPrivateKey(keyRef: string | null | undefined): Promise<void> {
  if (!keyRef || !hasNativeCoreBridge() || !keyRef.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
    return;
  }
  const rid = nativeRendererId;
  if (!rid) return;
  await invoke<unknown>("core_pgp_discard_pending_key", {
    rendererId: rid,
    keyHandle: keyRef,
  });
}

// ---------- 解析与导入 ----------

function isOpenPgpEmail(s: string): boolean {
  const parts = s.split("@");
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  if (!local || !domain) return false;
  return !/\s/.test(local) && !/\s/.test(domain);
}

/** 与 pigeon-core::pgp::parse_user_id 完全一致：保留无邮箱昵称（如 "小明"、"Alice (phone)"），不退化为空字符串 */
function parseWebUserId(uid?: { userID?: string; name?: string; email?: string } | null): { name: string; email: string } {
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
    if (isOpenPgpEmail(inside)) {
      const before = raw.slice(0, lt).trim();
      const lp = before.indexOf("(");
      const rp = before.lastIndexOf(")");
      const name = lp >= 0 && rp > lp ? before.slice(0, lp).trim() : before;
      return { name, email: inside };
    }
  }
  if (isOpenPgpEmail(raw)) {
    return { name: "", email: raw };
  }
  if (raw.endsWith(")")) {
    const lp = raw.indexOf("(");
    if (lp >= 0) {
      const before = raw.slice(0, lp).trim();
      if (before) return { name: before, email: "" };
    }
  }
  return { name: raw, email: "" };
}

export async function inspectPublicKey(armored: string): Promise<KeyInfo> {
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_pgp_inspect_public_key", { armored });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 OpenPGP 返回了无效的公钥信息");
    }
    const obj = raw as Record<string, unknown>;
    assertNativeKeys(obj, ["fingerprint", "name", "email", "keyId"]);
    if (typeof obj.name !== "string" || typeof obj.email !== "string") {
      throw new Error("原生 OpenPGP 返回了无效的用户标识字段");
    }
    return {
      fingerprint: assertLowerFingerprint(obj.fingerprint, "公钥指纹"),
      name: obj.name,
      email: obj.email,
      keyId: assertUpperKeyId(obj.keyId, "公钥 KeyID"),
    };
  }

  const key = await readStrictWebPublicKey(armored, "公钥");
  const uid = parseWebUserId(key.users.find((u) => u.userID)?.userID);
  return {
    fingerprint: key.getFingerprint().toLowerCase(),
    name: uid.name,
    email: uid.email,
    keyId: keyIdHex(key.getKeyID()) ?? "",
  };
}

/** 支持从二进制 OpenPGP 公钥文件（.pgp / .gpg）转换为 ASCII Armored 公钥（P2-05） */
export async function binaryPublicKeyToArmored(bytes: Uint8Array): Promise<string> {
  if (hasNativeCoreBridge()) {
    const res = await invoke<unknown>("core_pgp_binary_public_key_to_armored", {
      dataB64: bytesToB64(bytes),
    });
    if (typeof res !== "string" || !res.includes("BEGIN PGP PUBLIC KEY BLOCK")) {
      throw new Error("原生 OpenPGP 返回了无效的公钥 Armor");
    }
    return res;
  }

  const tags = walkRawOpenPgpKeyPackets(bytes);
  if (tags.some((t) => t === 5 || t === 7)) {
    throw new Error("检测到二进制私钥文件，请仅提供公钥");
  }
  if (tags[0] !== 6 || tags.filter((t) => t === 6).length !== 1) {
    throw new Error("检测到多个拼接或非法的二进制公钥，请仅提供单个公钥");
  }
  const openpgp = await loadWebPgp();
  const keys = await openpgp.readKeys({ binaryKeys: bytes });
  if (keys.length !== 1) {
    throw new Error("检测到多个拼接的二进制公钥，请仅提供单个公钥");
  }
  const key = keys[0];
  if (key.isPrivate()) {
    throw new Error("检测到二进制私钥文件，请仅提供公钥");
  }
  return key.armor();
}

/** 支持从二进制 OpenPGP 私钥文件（.pgp / .gpg）转换为私钥引用（原生返回不透明句柄，Web 返回 Armor） */
export async function binaryPrivateKeyToArmored(bytes: Uint8Array): Promise<string> {
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("二进制私钥导入期间会话已被锁定");
    }
    const gen = clientLockGen;
    let res: unknown;
    try {
      res = await invoke<unknown>("core_pgp_binary_private_key_to_armored", {
        rendererId,
        lockGen: gen,
        dataB64: bytesToB64(bytes),
      });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("二进制私钥导入期间会话已被锁定");
      }
      throw err;
    }
    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      if (typeof res === "string" && res.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
        await invoke("core_pgp_discard_pending_key", { rendererId, keyHandle: res }).catch(() => {});
      }
      throw new StaleUnlockSessionError("二进制私钥导入期间会话已被锁定");
    }
    return assertOpaquePendingKeyHandle(res, "二进制私钥导入句柄");
  }

  // R3-P1-01: 强制严格单私钥包流且完整消费全部字节，拒绝拼接多私钥、混入公钥或尾部多余字节
  const tags = walkRawOpenPgpKeyPackets(bytes);
  if (tags.some((t) => t === 6)) {
    throw new Error("检测到公钥数据包，请仅提供单个私钥文件");
  }
  if (tags[0] !== 5 || tags.filter((t) => t === 5).length !== 1) {
    throw new Error("检测到多个拼接或非法的二进制私钥，请仅提供单个私钥文件");
  }
  const openpgp = await loadWebPgp();
  const keys = await openpgp.readPrivateKeys({ binaryKeys: bytes });
  if (keys.length !== 1) {
    throw new Error("检测到多个拼接的二进制私钥，请仅提供单个私钥文件");
  }
  const key = keys[0];
  await assertWebKeyHasBoundEncryptionSubkey(key);
  return key.armor();
}

export interface ImportedIdentity {
  publicKey: string;
  /** 原生模式下为不透明句柄 `__PIGEON_PGP_HANDLE__:<id>`，Web 模式下为 ASCII Armored 私钥 */
  privateKey: string;
  fingerprint: string;
  name: string;
  email: string;
  hasPassphrase: boolean;
}

/** 判断 OpenPGP.js 异常是否明确源自“口令不符”，避免将密钥损坏或运行时故障误判为口令错误（P0-01） */
function isOpenPgpWrongPassphraseError(err: unknown): boolean {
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

/** 导入（恢复）身份：解析私钥并验证口令是否正确 */
export async function importIdentity(
  armoredPrivateKey: string,
  passphrase: string,
): Promise<ImportedIdentity> {
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("导入私钥期间会话已被锁定");
    }
    const gen = clientLockGen;
    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_import_identity", {
        rendererId,
        lockGen: gen,
        armoredPrivateKey,
        passphrase,
      });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("导入私钥期间会话已被锁定");
      }
      throw err;
    }
    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        const val = (raw as Record<string, unknown>).value;
        if (val && typeof val === "object" && !Array.isArray(val)) {
          const pk = (val as Record<string, unknown>).privateKey;
          if (typeof pk === "string" && pk.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
            await invoke("core_pgp_discard_pending_key", { rendererId, keyHandle: pk }).catch(() => {});
          }
        }
      }
      throw new StaleUnlockSessionError("导入私钥期间会话已被锁定");
    }
    return parseNativeUnlockOutcome(
      raw,
      (val) => {
        if (!val || typeof val !== "object" || Array.isArray(val)) {
          throw new Error("原生 OpenPGP 返回了无效的导入身份数据");
        }
        const obj = val as Record<string, unknown>;
        assertNativeKeys(obj, ["publicKey", "privateKey", "fingerprint", "name", "email", "hasPassphrase"]);
        if (
          typeof obj.publicKey !== "string" ||
          !obj.publicKey.includes("BEGIN PGP PUBLIC KEY BLOCK") ||
          typeof obj.name !== "string" ||
          typeof obj.email !== "string" ||
          typeof obj.hasPassphrase !== "boolean"
        ) {
          throw new Error("原生 OpenPGP 返回了损坏的导入身份字段");
        }
        const privateKeyHandle = assertOpaquePendingKeyHandle(obj.privateKey, "导入私钥句柄");
        return {
          publicKey: obj.publicKey,
          privateKey: privateKeyHandle,
          fingerprint: assertLowerFingerprint(obj.fingerprint, "导入身份指纹"),
          name: obj.name,
          email: obj.email,
          hasPassphrase: obj.hasPassphrase,
        };
      },
      "导入私钥",
    );
  }

  const key = await readStrictWebPrivateKey(armoredPrivateKey, true);
  const hasPassphrase = !key.isDecrypted();
  if (hasPassphrase) {
    if (!passphrase) throw new PassphraseMismatchError("该私钥受口令保护，请输入口令");
    try {
      const openpgp = await loadWebPgp();
      await openpgp.decryptKey({ privateKey: key, passphrase });
    } catch (err) {
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("口令错误，无法解锁私钥");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  const uid = parseWebUserId(key.users.find((u) => u.userID)?.userID);
  return {
    publicKey: key.toPublic().armor(),
    privateKey: armoredPrivateKey,
    fingerprint: key.getFingerprint().toLowerCase(),
    name: uid.name,
    email: uid.email,
    hasPassphrase,
  };
}

/** 纯验证私钥口令并返回局部解密密钥句柄，绝不污染全局解锁状态（P0-01, P0-02, A01, A04, R2-P1-02） */
export async function decryptPrivateKeyLocal(
  privateKeyArmored: string,
  passphrase: string,
): Promise<LocalPgpKeyHandle> {
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
    }
    const gen = clientLockGen;
    const requestId = `sr_${Date.now()}_${++stageRequestCounter}`;
    const cancelStageRequest = async (): Promise<void> => {
      if (nativeRendererId !== rendererId) return;
      try {
        await invoke<unknown>("core_pgp_cancel_stage_request", {
          rendererId,
          requestId,
          lockGen: gen,
        });
      } catch {
        // R2-P1-02: 若无法确认取消暂存请求，则对当前渲染会话置位 fail-closed
        if (nativeRendererId === rendererId) {
          unsyncedLock = true;
          clearLocalUnlockedCache();
        }
      }
    };

    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_stage_decrypt", {
        rendererId,
        armoredPrivateKey: privateKeyArmored,
        passphrase,
        lockGen: gen,
        requestId,
      });
    } catch (err) {
      await cancelStageRequest();
      // A01: 先复核锁定代次再决定抛取消异常还是底层错误，杜绝延迟失败触发后续误判
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
      }
      throw err;
    }

    // A01: 必须在解释 passphrase_mismatch / corrupted 之前检查 await 期间是否已锁定或重载！
    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      await cancelStageRequest();
      throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
    }

    const isValidatedNonOkOutcome =
      !!raw &&
      typeof raw === "object" &&
      !Array.isArray(raw) &&
      Object.keys(raw as Record<string, unknown>).length === 2 &&
      ((raw as Record<string, unknown>).status === "passphrase_mismatch" ||
        (raw as Record<string, unknown>).status === "corrupted") &&
      typeof (raw as Record<string, unknown>).reason === "string" &&
      ((raw as Record<string, unknown>).reason as string).length > 0;

    let staged: LocalPgpKeyHandle;
    try {
      staged = parseNativeUnlockOutcome(
        raw,
        (val) => {
          if (!val || typeof val !== "object" || Array.isArray(val)) {
            throw new Error("原生 OpenPGP 返回了无效的暂存私钥句柄");
          }
          const obj = val as Record<string, unknown>;
          assertNativeKeys(obj, ["handleId", "fingerprint", "lockGen", "stageSeq"]);
          if (typeof obj.handleId !== "string" || obj.handleId.length === 0) {
            throw new Error("原生 OpenPGP 返回了空的暂存句柄标识");
          }
          if (obj.lockGen !== gen) {
            throw new Error("原生 OpenPGP 返回了不匹配的锁定代次");
          }
          if (!isNonNegativeSafeInt(obj.stageSeq) || obj.stageSeq < 1) {
            throw new Error("原生 OpenPGP 返回了无效的暂存顺序号");
          }
          return {
            kind: "native" as const,
            handleId: obj.handleId,
            fingerprint: assertLowerFingerprint(obj.fingerprint, "暂存私钥指纹"),
            lockGen: gen,
            stageSeq: obj.stageSeq,
            rendererId,
          };
        },
        "暂存解密私钥",
      );
    } catch (parseErr) {
      // R2-P1-02: 无论返回 null、缺 status、畸形对象还是坏元数据，一律按 requestId 精确取消，保留其他并发暂存
      if (!isValidatedNonOkOutcome) {
        await cancelStageRequest();
      }
      throw parseErr;
    }

    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      await cancelStageRequest();
      throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
    }
    return staged;
  }

  const startSeq = clientLockSeq;
  const gen = clientLockGen;
  const key = await readStrictWebPrivateKey(privateKeyArmored, true);
  let unlocked = key;
  if (!key.isDecrypted()) {
    if (!passphrase) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen) {
        throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
      }
      throw new PassphraseMismatchError("口令错误");
    }
    try {
      const openpgp = await loadWebPgp();
      unlocked = await openpgp.decryptKey({ privateKey: key, passphrase });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen) {
        throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
      }
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("口令错误");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  if (clientLockSeq !== startSeq || clientLockGen !== gen) {
    throw new StaleUnlockSessionError("私钥解密期间会话已被锁定");
  }
  return {
    kind: "web",
    key: unlocked,
    fingerprint: unlocked.getFingerprint().toLowerCase(),
    lockGen: gen,
  };
}

/** 释放未提交的局部解密私钥句柄（原生端立即记录本地作废并从 Rust 暂存表清零移除，R2-P1-05） */
export async function discardLocalPrivateKey(
  handle: LocalPgpKeyHandle | null | undefined,
): Promise<void> {
  if (!handle) return;
  if (handle.kind === "native" && hasNativeCoreBridge()) {
    discardedNativeHandles.add(handle.handleId);
    await invoke<unknown>("core_pgp_discard_staged", {
      rendererId: handle.rendererId,
      handleId: handle.handleId,
    });
  }
}

/** 仅验证私钥口令是否正确，不改变全局内存状态（原生端无状态校验，绑定 rendererId + lockGen） */
export async function verifyPassphraseLocal(
  privateKeyArmored: string,
  passphrase: string,
): Promise<void> {
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("口令校验期间会话已被锁定");
    }
    const gen = clientLockGen;
    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_verify_passphrase", {
        rendererId,
        lockGen: gen,
        armoredPrivateKey: privateKeyArmored,
        passphrase,
      });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("口令校验期间会话已被锁定");
      }
      throw err;
    }
    if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("口令校验期间会话已被锁定");
    }
    parseNativeUnlockOutcome(
      raw,
      (val) => {
        // A11: core_pgp_verify_passphrase 的 Rust 单元类型 () 序列化严格为 null
        if (val !== null) {
          throw new Error("原生 OpenPGP 返回了非 null 的口令校验结果值");
        }
        return undefined;
      },
      "校验私钥口令",
    );
    return;
  }
  await decryptPrivateKeyLocal(privateKeyArmored, passphrase);
}

/** 将已通过全链路校验的局部解密私钥句柄提交到全局会话（串行化 + session_rev + commit_token 定向对账，A04, A09） */
export async function commitUnlockedPrivateKey(decrypted: LocalPgpKeyHandle): Promise<void> {
  if (hasNativeCoreBridge()) {
    if (decrypted.kind !== "native") {
      throw new Error("原生模式下禁止提交 Web 私钥句柄");
    }
    const runCommit = async (): Promise<void> => {
      if (unsyncedLock) {
        await discardLocalPrivateKey(decrypted).catch(() => {});
        throw new Error("原生私钥锁定尚未同步，拒绝提交暂存私钥句柄");
      }
      const startSeq = clientLockSeq;
      const rid = nativeRendererId;
      if (!rid || decrypted.rendererId !== rid || decrypted.lockGen !== clientLockGen) {
        await discardLocalPrivateKey(decrypted).catch(() => {});
        throw new StaleUnlockSessionError("会话已锁定或重载，拒绝提交过期私钥句柄");
      }
      await pendingLockPromise;
      if (
        unsyncedLock ||
        clientLockSeq !== startSeq ||
        nativeRendererId !== rid ||
        decrypted.lockGen !== clientLockGen
      ) {
        await discardLocalPrivateKey(decrypted).catch(() => {});
        throw new StaleUnlockSessionError("会话已锁定或重载，拒绝提交过期私钥句柄");
      }

      const expectedSessionRev = clientSessionRev;
      const commitToken = `ct_${Date.now()}_${++commitCounter}`;
      const surgicalReconcile = async () => {
        try {
          const revRaw = await invoke<unknown>("core_pgp_revoke_commit_or_staged", {
            rendererId: rid,
            handleId: decrypted.handleId,
            commitToken,
            lockGen: decrypted.lockGen,
          });
          if (!isNonNegativeSafeInt(revRaw)) {
            throw new Error("定向撤销返回了无效的会话修订号");
          }
          if (nativeRendererId === rid && revRaw > clientSessionRev) {
            clientSessionRev = revRaw;
          }
        } catch {
          // A04 & R2-P2-01: 仅当发起提交的 rendererId 仍是当前活动渲染会话时才置位 fail-closed，
          // 绝不因已退休渲染会话的滞后对账失败污染强制重初始化后的新会话
          if (nativeRendererId === rid) {
            unsyncedLock = true;
            clearLocalUnlockedCache();
          }
        }
      };

      let raw: unknown;
      try {
        raw = await invoke<unknown>("core_pgp_commit_staged", {
          rendererId: rid,
          handleId: decrypted.handleId,
          lockGen: decrypted.lockGen,
          expectedSessionRev,
          commitToken,
        });
      } catch (err) {
        // A04 & A09: IPC 丢失响应/超时/被拒绝时仅定向撤销本次 commitToken，绝不误伤后续新会话
        await surgicalReconcile();
        if (clientLockSeq !== startSeq || nativeRendererId !== rid || decrypted.lockGen !== clientLockGen) {
          throw new StaleUnlockSessionError("提交解锁会话期间已被锁定，操作已中止");
        }
        throw err;
      }

      let committedFp: string;
      let committedRev: number;
      try {
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          throw new Error("原生 OpenPGP 返回了无效的提交响应格式");
        }
        const obj = raw as Record<string, unknown>;
        const objKeys = Object.keys(obj);
        if (objKeys.length !== 2 || !("fingerprint" in obj) || !("sessionRev" in obj)) {
          throw new Error("原生 OpenPGP 返回了包含非法字段的提交响应结构");
        }
        committedFp = assertLowerFingerprint(obj.fingerprint, "已提交私钥指纹");
        // R2-P1-03: 单步提交必须精确递增 +1，拒绝跳号或回退的 sessionRev
        if (!isNonNegativeSafeInt(obj.sessionRev) || obj.sessionRev !== expectedSessionRev + 1) {
          throw new Error("原生 OpenPGP 返回了非预期步长的会话修订号");
        }
        committedRev = obj.sessionRev;
        if (committedFp !== decrypted.fingerprint) {
          throw new Error("原生 OpenPGP 提交后的私钥指纹与预期不符");
        }
      } catch (validateErr) {
        await surgicalReconcile();
        throw validateErr;
      }

      if (
        unsyncedLock ||
        clientLockSeq !== startSeq ||
        nativeRendererId !== rid ||
        decrypted.lockGen !== clientLockGen
      ) {
        // 提交返回前已发生并发锁定：仅定向撤销本次 commitToken，绝不误伤更新的会话
        await surgicalReconcile();
        throw new StaleUnlockSessionError("提交解锁会话期间已被锁定，操作已中止");
      }

      unlockedNative = true;
      unlockedNativeLockGen = decrypted.lockGen;
      unlockedNativeSessionRev = committedRev;
      clientSessionRev = committedRev;
      unlockedFingerprint = committedFp;
    };

    const next = pendingCommitPromise.then(runCommit, runCommit);
    pendingCommitPromise = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  if (decrypted.kind !== "web") {
    throw new Error("Web 模式下无法提交原生私钥句柄");
  }
  if (decrypted.lockGen !== clientLockGen) {
    throw new StaleUnlockSessionError("会话已锁定，拒绝提交过期私钥句柄");
  }
  unlockedWebPrivate = decrypted.key;
  unlockedFingerprint = decrypted.fingerprint;
}

/** 修改身份口令：先解锁旧口令，再以新口令重新封装私钥（原生返回不透明句柄，Web 返回 Armor，A02） */
export async function changePassphrase(
  armoredPrivateKey: string,
  oldPass: string,
  newPass: string,
): Promise<string> {
  if (hasNativeCoreBridge()) {
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("修改口令期间会话已被锁定");
    }
    const gen = clientLockGen;
    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_change_passphrase", {
        rendererId,
        lockGen: gen,
        armoredPrivateKey,
        oldPass,
        newPass,
      });
    } catch (err) {
      if (clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("修改口令期间会话已被锁定");
      }
      throw err;
    }
    // R2-P1-05: await 后立即复核锁定代次与渲染会话，若期间发生锁屏则丢弃句柄并抛出取消
    if (unsyncedLock || clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      if (raw && typeof raw === "object" && !Array.isArray(raw)) {
        const val = (raw as Record<string, unknown>).value;
        if (typeof val === "string" && val.startsWith(PENDING_KEY_HANDLE_PREFIX)) {
          await invoke("core_pgp_discard_pending_key", { rendererId, keyHandle: val }).catch(() => {});
        }
      }
      throw new StaleUnlockSessionError("修改口令期间会话已被锁定，操作已中止");
    }
    return parseNativeUnlockOutcome(
      raw,
      (val) => assertOpaquePendingKeyHandle(val, "修改口令后私钥句柄"),
      "修改私钥口令",
    );
  }

  const openpgp = await loadWebPgp();
  const key = await readStrictWebPrivateKey(armoredPrivateKey, true);
  let decrypted = key;
  if (!key.isDecrypted()) {
    if (!oldPass) throw new PassphraseMismatchError("原口令错误");
    try {
      // 注意：decryptKey 返回新对象，不修改原对象
      decrypted = await openpgp.decryptKey({ privateKey: key, passphrase: oldPass });
    } catch (err) {
      if (isOpenPgpWrongPassphraseError(err)) {
        throw new PassphraseMismatchError("原口令错误");
      }
      throw err instanceof Error ? err : new Error("私钥解密失败（数据损坏或运行环境异常）");
    }
  }
  const reEncrypted = newPass
    ? await openpgp.encryptKey({ privateKey: decrypted, passphrase: newPass })
    : decrypted;
  return reEncrypted.armor();
}

/**
 * 仅用于导出完整加密备份：强制使用非空（>=6 位）备份口令重新加密私钥，
 * 原生端强制绑定实时解锁活动会话并在返回前复核锁定状态，绝不泄漏明文私钥（A02, R2-P0-02, R2-P1-05）。
 */
export async function exportProtectedPrivateKey(
  armoredPrivateKey: string,
  oldPass: string,
  backupPass: string,
): Promise<string> {
  if (!backupPass || backupPass.length < 6) {
    throw new Error("请为完整身份备份设置至少 6 位加密口令");
  }
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActiveSession();
    let raw: unknown;
    try {
      raw = await invoke<unknown>("core_pgp_export_protected_private_key", {
        rendererId: snap.rendererId,
        lockGen: snap.lockGen,
        sessionRev: snap.sessionRev,
        armoredPrivateKey,
        oldPass,
        backupPass,
      });
    } catch (err) {
      try {
        assertNativeActiveUnchanged(snap);
      } catch {
        throw new StaleUnlockSessionError("导出备份私钥期间会话已被锁定，操作已中止");
      }
      throw err;
    }
    // R2-P1-05: 导出备份返回前立即复核活动会话未被锁定或切换
    try {
      assertNativeActiveUnchanged(snap);
    } catch {
      throw new StaleUnlockSessionError("导出备份私钥期间会话已被锁定，操作已中止");
    }
    return parseNativeUnlockOutcome(
      raw,
      (val) => {
        if (typeof val !== "string" || !val.includes("BEGIN PGP PRIVATE KEY BLOCK")) {
          throw new Error("原生 OpenPGP 返回了无效的加密备份私钥 Armor");
        }
        return val;
      },
      "导出受保护备份私钥",
    );
  }

  const armored = await changePassphrase(armoredPrivateKey, oldPass, backupPass);
  const parsed = await readStrictWebPrivateKey(armored, true);
  if (parsed.isDecrypted()) {
    throw new Error("备份私钥未受口令保护，已中止导出");
  }
  await verifyPassphraseLocal(armored, backupPass);
  return armored;
}

// ---------- 解锁 ----------

export async function unlockIdentity(
  privateKeyArmored: string,
  passphrase: string,
): Promise<void> {
  const decrypted = await decryptPrivateKeyLocal(privateKeyArmored, passphrase);
  try {
    await commitUnlockedPrivateKey(decrypted);
  } catch (err) {
    await discardLocalPrivateKey(decrypted).catch(() => {});
    throw err;
  }
}

// ---------- 加解密（Binary UTF-8 帧加密 + 签名 / 解密 + 验签，兼容旧版 Text 帧，A10, A13, A19） ----------

export async function encryptFor(
  plaintext: string,
  contactPublicKeyArmored: string,
): Promise<Uint8Array> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActiveSession();
    const res = await invoke<unknown>("core_pgp_encrypt_for", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      sessionRev: snap.sessionRev,
      plaintext,
      recipientPubArmor: contactPublicKeyArmored,
    });
    assertNativeActiveUnchanged(snap);
    return decodeStrictB64Bounded(res, "PGP 密文", MAX_PGP_MESSAGE_BYTES);
  }

  const signingKey = await requireWebUnlocked();
  const encryptionKey = await readStrictWebPublicKey(contactPublicKeyArmored, "收件人公钥");
  // A13: 显式 Binary UTF-8 帧，完整保留 \r、\r\n、\n 与前导 BOM
  const openpgp = await loadWebPgp();
  const message = await openpgp.createMessage({ binary: new TextEncoder().encode(plaintext) });
  return openpgp.encrypt({
    message,
    encryptionKeys: encryptionKey,
    signingKeys: signingKey,
    format: "binary",
  });
}

/** 使用临时私钥或未提交的局部私钥句柄为另一方公钥加密并签名消息（P1-04, A10, A13） */
export async function encryptAndSignWithKey(
  plaintext: string,
  recipientPublicKeyArmored: string,
  senderPrivateKey: LocalPgpKeyHandle | string,
  passphrase = "",
): Promise<Uint8Array> {
  if (hasNativeCoreBridge()) {
    if (typeof senderPrivateKey === "string") {
      if (senderPrivateKey === STORED_KEY_SENTINEL) {
        throw new Error("禁止通过临时私钥接口访问已存储身份私钥，请使用已解锁的活动会话接口");
      }
      const rendererId = await ensureNativeRendererReady();
      const startSeq = clientLockSeq;
      await pendingLockPromise;
      if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
        throw new StaleUnlockSessionError("加密期间会话已被锁定");
      }
      const gen = clientLockGen;
      const res = await invoke<unknown>("core_pgp_encrypt_with_armored", {
        rendererId,
        lockGen: gen,
        plaintext,
        recipientPubArmor: recipientPublicKeyArmored,
        senderPrivateKeyArmored: senderPrivateKey,
        passphrase,
      });
      if (unsyncedLock || clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
        throw new Error("加密期间会话已锁定，结果已丢弃");
      }
      return decodeStrictB64Bounded(res, "PGP 密文", MAX_PGP_MESSAGE_BYTES);
    }
    if (senderPrivateKey.kind !== "native") {
      throw new Error("原生模式下禁止使用 Web 私钥句柄加密");
    }
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (
      unsyncedLock ||
      discardedNativeHandles.has(senderPrivateKey.handleId) ||
      clientLockSeq !== startSeq ||
      senderPrivateKey.rendererId !== nativeRendererId ||
      senderPrivateKey.lockGen !== clientLockGen
    ) {
      throw new Error("会话已锁定或暂存私钥句柄已释放");
    }
    const res = await invoke<unknown>("core_pgp_encrypt_with_staged", {
      rendererId: senderPrivateKey.rendererId,
      handleId: senderPrivateKey.handleId,
      lockGen: senderPrivateKey.lockGen,
      plaintext,
      recipientPubArmor: recipientPublicKeyArmored,
    });
    if (
      unsyncedLock ||
      discardedNativeHandles.has(senderPrivateKey.handleId) ||
      clientLockSeq !== startSeq ||
      senderPrivateKey.rendererId !== nativeRendererId ||
      senderPrivateKey.lockGen !== clientLockGen
    ) {
      throw new Error("加密期间会话已锁定或暂存句柄已释放，结果已丢弃");
    }
    return decodeStrictB64Bounded(res, "PGP 密文", MAX_PGP_MESSAGE_BYTES);
  }

  const openpgp = await loadWebPgp();
  let signingKey: PrivateKey;
  if (typeof senderPrivateKey === "string") {
    let parsed = await readStrictWebPrivateKey(senderPrivateKey, false);
    if (!parsed.isDecrypted()) {
      parsed = await openpgp.decryptKey({ privateKey: parsed, passphrase });
    }
    signingKey = parsed;
  } else {
    if (senderPrivateKey.kind !== "web") {
      throw new Error("Web 模式下无法使用原生私钥句柄加密");
    }
    signingKey = senderPrivateKey.key;
  }
  const encryptionKey = await readStrictWebPublicKey(recipientPublicKeyArmored, "收件人公钥");
  const message = await openpgp.createMessage({ binary: new TextEncoder().encode(plaintext) });
  return openpgp.encrypt({
    message,
    encryptionKeys: encryptionKey,
    signingKeys: signingKey,
    format: "binary",
  });
}

export interface DecryptResult {
  text: string;
  /** 提供了对方公钥且至少一个签名验证通过 */
  signatureOk: boolean;
  /** 签名者 keyID（验签通过时归属已通过验签的签名，否则回退至首条签名用于定位未知联系人，A19） */
  signerKeyId: string | null;
}

export async function decryptFrom(
  binary: Uint8Array,
  verificationPublicKeyArmored?: string | null,
): Promise<DecryptResult> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActiveSession();
    const raw = await invoke<unknown>("core_pgp_decrypt_from", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      sessionRev: snap.sessionRev,
      binaryB64: bytesToB64(binary),
      verificationPubArmor: verificationPublicKeyArmored ?? null,
    });
    // A10: 必须在返回解密明文前复核会话未被锁定或切换
    assertNativeActiveUnchanged(snap);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("原生 OpenPGP 返回了无效的解密结果格式");
    }
    const obj = raw as Record<string, unknown>;
    assertNativeKeys(obj, ["text", "signatureOk", "signerKeyId"]);
    if (typeof obj.text !== "string" || typeof obj.signatureOk !== "boolean") {
      throw new Error("原生 OpenPGP 返回了损坏的解密结果字段");
    }
    let signerKeyId: string | null = null;
    if (obj.signerKeyId !== null) {
      signerKeyId = assertUpperKeyId(obj.signerKeyId, "签名者 KeyID");
    }
    return { text: obj.text, signatureOk: obj.signatureOk, signerKeyId };
  }

  const startSeq = clientLockSeq;
  const decryptionKey = await requireWebUnlocked();
  const openpgp = await loadWebPgp();
  const message = await openpgp.readMessage({ binaryMessage: binary });
  let verificationKeys: Key | undefined;
  if (verificationPublicKeyArmored) {
    verificationKeys = await readStrictWebPublicKey(verificationPublicKeyArmored, "验签公钥");
  }

  // A13: 单次解密并解压缩以准确区分 Binary 与旧版 Text 字面包，避免 format:"utf8" 破坏 Binary 帧中的 \r\n 或前导 BOM
  const decryptedMsg = await message.decrypt([decryptionKey]);
  const unwrapped = decryptedMsg.unwrapCompressed();
  const literalPacket = unwrapped.packets.findPacket(openpgp.enums.packet.literalData) as
    | { format?: number }
    | undefined;
  const isBinaryLiteral = literalPacket?.format === openpgp.enums.literal.binary;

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
          verifiedSignerKeyId = keyIdHex(s.keyID);
          break;
        }
      } catch {
        // 验证失败，继续检查下一个签名
      }
    }
  }
  if (clientLockSeq !== startSeq || unlockedWebPrivate !== decryptionKey) {
    throw new Error("解密期间私钥会话已锁定，结果已丢弃");
  }
  // A19: 验签通过时归属已通过验签的签名者，否则回退首条签名
  const signerKeyId = verifiedSignerKeyId ?? (sigs.length > 0 ? keyIdHex(sigs[0].keyID) : null);
  const rawBytes = verified.data as Uint8Array;
  const text = isBinaryLiteral
    ? new TextDecoder("utf-8", { ignoreBOM: true }).decode(rawBytes)
    : new TextDecoder("utf-8", { ignoreBOM: false }).decode(rawBytes).replace(/\r\n/g, "\n");
  return { text, signatureOk, signerKeyId };
}

/** 从密文中取出签名者 keyID（不解密），用于把未知密文归到联系人 */
export async function peekSignerKeyId(binary: Uint8Array): Promise<string | null> {
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_pgp_peek_signer_key_id", {
      binaryB64: bytesToB64(binary),
    });
    if (raw === null) return null;
    return assertUpperKeyId(raw, "探测签名者 KeyID");
  }

  try {
    const openpgp = await loadWebPgp();
    const message = await openpgp.readMessage({ binaryMessage: binary });
    const ids = message.getSigningKeyIDs();
    return ids.length > 0 ? keyIdHex(ids[0]) : null;
  } catch {
    return null;
  }
}

// ---------- 网络认证（对中继的挑战签名） ----------

/** 使用已解密的局部私钥句柄对字节数据做分离签名，绝不污染全局解锁态（NEW-P0-03, P0-05, A10） */
export async function signDetachedB64WithKey(
  data: Uint8Array,
  signingKey: LocalPgpKeyHandle,
): Promise<string> {
  if (hasNativeCoreBridge()) {
    if (signingKey.kind !== "native") {
      throw new Error("原生模式下禁止使用 Web 私钥句柄签名");
    }
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (
      unsyncedLock ||
      discardedNativeHandles.has(signingKey.handleId) ||
      clientLockSeq !== startSeq ||
      signingKey.rendererId !== nativeRendererId ||
      signingKey.lockGen !== clientLockGen
    ) {
      throw new Error("会话已锁定或暂存签名句柄已释放");
    }
    const raw = await invoke<unknown>("core_pgp_sign_detached_with_staged", {
      rendererId: signingKey.rendererId,
      handleId: signingKey.handleId,
      lockGen: signingKey.lockGen,
      dataB64: bytesToB64(data),
    });
    if (
      unsyncedLock ||
      discardedNativeHandles.has(signingKey.handleId) ||
      clientLockSeq !== startSeq ||
      signingKey.rendererId !== nativeRendererId ||
      signingKey.lockGen !== clientLockGen
    ) {
      throw new Error("签名期间会话已锁定或暂存句柄已释放，结果已丢弃");
    }
    return parseStrictNonEmptyB64String(raw, "PGP 分离签名", MAX_PGP_SIG_BYTES);
  }

  if (signingKey.kind !== "web") {
    throw new Error("Web 模式下无法使用原生私钥句柄签名");
  }
  const openpgp = await loadWebPgp();
  const message = await openpgp.createMessage({ binary: data });
  const sig = await openpgp.sign({
    message,
    signingKeys: signingKey.key,
    detached: true,
    format: "binary",
  });
  return bytesToB64(sig as Uint8Array);
}

/** 对字节数据做分离签名（返回二进制 OpenPGP 签名包的 base64） */
export async function signDetachedB64(data: Uint8Array): Promise<string> {
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActiveSession();
    const raw = await invoke<unknown>("core_pgp_sign_detached", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      sessionRev: snap.sessionRev,
      dataB64: bytesToB64(data),
    });
    assertNativeActiveUnchanged(snap);
    return parseStrictNonEmptyB64String(raw, "PGP 分离签名");
  }

  const signingKey = await requireWebUnlocked();
  const openpgp = await loadWebPgp();
  const message = await openpgp.createMessage({ binary: data });
  const sig = await openpgp.sign({
    message,
    signingKeys: signingKey,
    detached: true,
    format: "binary",
  });
  return bytesToB64(sig as Uint8Array);
}

export async function signDetachedWithPrivateKeyB64(
  data: Uint8Array,
  armoredPrivateKey: string,
  passphrase = "",
): Promise<string> {
  if (hasNativeCoreBridge()) {
    if (armoredPrivateKey === STORED_KEY_SENTINEL) {
      throw new Error("禁止通过临时签名接口访问已存储身份私钥，请使用已解锁的活动会话接口");
    }
    const rendererId = await ensureNativeRendererReady();
    const startSeq = clientLockSeq;
    await pendingLockPromise;
    if (unsyncedLock || clientLockSeq !== startSeq || nativeRendererId !== rendererId) {
      throw new StaleUnlockSessionError("签名期间会话已被锁定");
    }
    const gen = clientLockGen;
    const raw = await invoke<unknown>("core_pgp_sign_detached_with_armored", {
      rendererId,
      lockGen: gen,
      dataB64: bytesToB64(data),
      armoredPrivateKey,
      passphrase,
    });
    if (unsyncedLock || clientLockSeq !== startSeq || clientLockGen !== gen || nativeRendererId !== rendererId) {
      throw new Error("签名期间会话已锁定，结果已丢弃");
    }
    return parseStrictNonEmptyB64String(raw, "PGP 分离签名", MAX_PGP_SIG_BYTES);
  }

  const openpgp = await loadWebPgp();
  let key = await readStrictWebPrivateKey(armoredPrivateKey, false);
  if (!key.isDecrypted()) {
    key = await openpgp.decryptKey({ privateKey: key, passphrase });
  }
  const message = await openpgp.createMessage({ binary: data });
  const sig = await openpgp.sign({
    message,
    signingKeys: key,
    detached: true,
    format: "binary",
  });
  return bytesToB64(sig as Uint8Array);
}

/** 验证分离签名（含公钥严格校验，拒绝私钥、吊销/过期密钥、非规范 Base64 或畸形输入） */
export async function verifyDetachedB64(
  data: Uint8Array,
  sigB64: string,
  armoredPublicKey: string,
): Promise<boolean> {
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_pgp_verify_detached", {
      dataB64: bytesToB64(data),
      sigB64,
      armoredPublicKey,
    });
    if (typeof raw !== "boolean") {
      throw new Error("原生 OpenPGP 返回了非布尔值的验签结果");
    }
    return raw;
  }

  try {
    const key = await readStrictWebPublicKey(armoredPublicKey, "验签公钥");
    const sigBytes = decodeStrictB64Bounded(sigB64, "PGP 分离签名", MAX_PGP_SIG_BYTES);
    const openpgp = await loadWebPgp();
    const message = await openpgp.createMessage({ binary: data });
    const signature = await openpgp.readSignature({
      binarySignature: sigBytes,
    });
    const result = await openpgp.verify({ message, verificationKeys: key, signature });
    if (!result.signatures.length) return false;
    return (await result.signatures[0].verified) === true;
  } catch {
    return false;
  }
}

/** 群组消息：加密给多个收件人（openpgp 原生多收件人支持），并附本人签名 */
export async function encryptForMany(
  plaintext: string,
  contactPublicKeyArmors: string[],
): Promise<Uint8Array> {
  if (contactPublicKeyArmors.length === 0) throw new Error("没有可用的收件人公钥");
  if (hasNativeCoreBridge()) {
    const snap = await requireNativeActiveSession();
    const raw = await invoke<unknown>("core_pgp_encrypt_for_many", {
      rendererId: snap.rendererId,
      lockGen: snap.lockGen,
      sessionRev: snap.sessionRev,
      plaintext,
      recipientPubArmors: contactPublicKeyArmors,
    });
    assertNativeActiveUnchanged(snap);
    return decodeStrictB64Bounded(raw, "PGP 多收件人密文", MAX_PGP_MESSAGE_BYTES);
  }

  const signingKey = await requireWebUnlocked();
  const encryptionKeys = await Promise.all(
    contactPublicKeyArmors.map((a) => readStrictWebPublicKey(a, "收件人公钥")),
  );
  const openpgp = await loadWebPgp();
  const message = await openpgp.createMessage({ binary: new TextEncoder().encode(plaintext) });
  return openpgp.encrypt({
    message,
    encryptionKeys,
    signingKeys: signingKey,
    format: "binary",
  });
}

// ---------- 经典 PGP 绑定上下文内文（防跨房间/跨会话重放） ----------

export const PGP_CTX_MAGIC = "PIGEON_CTX_V1";

export interface PgpMessageContext {
  v: 1;
  magic: typeof PGP_CTX_MAGIC;
  text: string;
  ts: number;
  from: string;
  roomId?: string;
  msgId?: string;
  recipients?: string[];
}

export function encodePgpContext(opts: {
  text: string;
  from: string;
  roomId?: string;
  msgId?: string;
  recipients?: string[];
  ts?: number;
}): string {
  const ts = opts.ts ?? Date.now();
  if (typeof ts !== "number" || !Number.isSafeInteger(ts)) {
    throw new Error("PGP 上下文时间戳必须为安全整数");
  }
  const payload: PgpMessageContext = {
    v: 1,
    magic: PGP_CTX_MAGIC,
    text: opts.text,
    ts,
    from: opts.from.toLowerCase().replace(/\s/g, ""),
    ...(opts.roomId ? { roomId: opts.roomId } : {}),
    ...(opts.msgId ? { msgId: opts.msgId } : {}),
    ...(opts.recipients
      ? { recipients: [...new Set(opts.recipients.map((f) => f.toLowerCase().replace(/\s/g, "")))].sort() }
      : {}),
  };
  return JSON.stringify(payload);
}

/** 严格解析 PIGEON_CTX_V1，强制安全整数 ts 并剥离未知附加属性，与 Rust decode_pgp_context 100% 一致（A17） */
export function decodePgpContext(plaintext: string): { text: string; ctx: PgpMessageContext | null } {
  const trimmed = plaintext.trim();
  if (trimmed.startsWith("{") && trimmed.includes(PGP_CTX_MAGIC)) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { text: plaintext, ctx: null };
      }
      const obj = parsed as Record<string, unknown>;
      if (
        obj.v === 1 &&
        obj.magic === PGP_CTX_MAGIC &&
        typeof obj.text === "string" &&
        typeof obj.from === "string" &&
        typeof obj.ts === "number" &&
        Number.isSafeInteger(obj.ts) &&
        (obj.msgId === undefined || (typeof obj.msgId === "string" && obj.msgId.length > 0 && obj.msgId.length <= 128)) &&
        (obj.roomId === undefined || (typeof obj.roomId === "string" && obj.roomId.length <= 256)) &&
        (obj.recipients === undefined ||
          (Array.isArray(obj.recipients) && obj.recipients.every((r) => typeof r === "string" && r.length > 0)))
      ) {
        const ctx: PgpMessageContext = {
          v: 1,
          magic: PGP_CTX_MAGIC,
          text: obj.text,
          ts: obj.ts,
          from: obj.from,
          ...(obj.roomId !== undefined ? { roomId: obj.roomId } : {}),
          ...(obj.msgId !== undefined ? { msgId: obj.msgId } : {}),
          ...(obj.recipients !== undefined ? { recipients: [...obj.recipients] } : {}),
        };
        return { text: obj.text, ctx };
      }
    } catch {
      // 非结构化正文，回落为普通纯文本
    }
  }
  return { text: plaintext, ctx: null };
}

// ---------- 安全码（仿 Signal：双方指纹 → 60 位数字） ----------

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data as unknown as ArrayBuffer);
  return new Uint8Array(digest);
}

/** 双方各自显示相同的安全码，当面比对一致即确认密钥未被打包 */
export async function safetyNumber(fprA: string, fprB: string): Promise<string> {
  if (hasNativeCoreBridge()) {
    const raw = await invoke<unknown>("core_pgp_safety_number_v1", { fprA, fprB });
    if (typeof raw !== "string" || !SAFETY_NUM_RE.test(raw)) {
      throw new Error("原生 OpenPGP 返回了无效的安全码格式");
    }
    return raw;
  }

  const a = fprA.toLowerCase().replace(/\s/g, "");
  const b = fprB.toLowerCase().replace(/\s/g, "");
  const [first, second] = [a, b].sort();
  const input = new TextEncoder().encode(first + second);
  const h1 = await sha256(input);
  const h2 = await sha256(h1);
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
