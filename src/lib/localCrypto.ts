// 本地静态加密工具（P1-05, NEW-P0-02, NEW-P1-05）：
// - 从已解锁的长期抗量子签名密钥派生 32 字节本地数据加密密钥（localDek）
// - 改密仅重新封装 PQ 密钥环而不改变签名种子，预钥轮换也不改变签名种子，因此历史本地密文始终可读
// - 锁定时立即覆零并丢弃内存中的 localDek；任何受保护写入在缺少有效 DEK 时严格失败（绝不明文回落）
// - 附件采用 PGA2 版本化认证分帧（绑定 storageId、分片序号、总片数与末帧标志，限制单帧长度，支持整文件长度与 SHA-256 校验）
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { b64, unb64, type PqKeyring } from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";

export const LOCAL_ENC_PREFIX = "__PIGEON_LOCAL_V1__:";
const ATT_MAGIC_V1 = new Uint8Array([0x50, 0x47, 0x41, 0x31]); // "PGA1"
const ATT_MAGIC_V2 = new Uint8Array([0x50, 0x47, 0x41, 0x32]); // "PGA2"
const ATT_V2_HEADER_LEN = 17; // 4B magic + 1B flags + 4B chunkIdx + 4B totalChunks + 4B bodyLen
const ATT_FLAG_FINAL = 0x01;
/** 单帧最大密文体（2 MiB），防止损坏/恶意长度字段触发大内存分配（NEW-P1-05） */
export const MAX_AT_REST_FRAME_BODY_BYTES = 2 * 1024 * 1024;

const textEncoder = new TextEncoder();
// P2-03: 严格 UTF-8 解码并保留前导 U+FEFF BOM（与 Rust String::from_utf8 逐字节对齐）
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeStrictLocalB64(raw: string): Uint8Array {
  if (typeof raw !== "string" || raw.length === 0 || raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    throw new LocalAttachmentIntegrityError("本地加密记录 Base64 损坏");
  }
  try {
    const bytes = unb64(raw);
    if (b64(bytes) !== raw) {
      throw new LocalAttachmentIntegrityError("本地加密记录 Base64 非规范编码");
    }
    return bytes;
  } catch (err) {
    if (err instanceof LocalAttachmentIntegrityError) throw err;
    throw new LocalAttachmentIntegrityError("本地加密记录 Base64 损坏");
  }
}

export class LocalCryptoUnavailableError extends Error {
  constructor(message = "本地数据密钥未解锁，已拒绝写入明文") {
    super(message);
    this.name = "LocalCryptoUnavailableError";
  }
}

export class LocalAttachmentIntegrityError extends Error {
  constructor(message = "本地加密附件完整性校验失败") {
    super(message);
    this.name = "LocalAttachmentIntegrityError";
  }
}

export type LocalAttachmentFormat = "pga2" | "pga1" | "plain";

function requireValidDek(dek: Uint8Array | null | undefined): Uint8Array {
  if (!dek || dek.byteLength !== 32) {
    throw new LocalCryptoUnavailableError();
  }
  // 防御已覆零的失效密钥（全 0 字节视为已锁清除）
  let nonZero = 0;
  for (let i = 0; i < dek.byteLength; i++) nonZero |= dek[i];
  if (nonZero === 0) {
    throw new LocalCryptoUnavailableError("本地数据密钥已清除，请重新解锁");
  }
  return dek;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function deriveLocalDek(keyring: PqKeyring): Uint8Array {
  const edSk = unb64(keyring.edSk);
  const dsaSk = unb64(keyring.mldsaSk);
  const ikm = new Uint8Array(edSk.length + dsaSk.length);
  ikm.set(edSk, 0);
  ikm.set(dsaSk, edSk.length);
  const salt = textEncoder.encode("pigeon-local-at-rest-salt-v1");
  const info = textEncoder.encode("pigeon-local-dek-v1");
  try {
    return hkdf(sha256, ikm, salt, info, 32);
  } finally {
    ikm.fill(0);
    edSk.fill(0);
    dsaSk.fill(0);
  }
}

export function zeroizeBytes(buf: Uint8Array | null | undefined): void {
  if (buf) buf.fill(0);
}

/** 严格加密落盘字符串：缺少有效 DEK 时直接抛 LocalCryptoUnavailableError，绝不降级明文（NEW-P0-02） */
export function encryptLocalString(dek: Uint8Array | null, plain: string, aadScope = "text"): string {
  const key = requireValidDek(dek);
  const nonce = randomSeed(24);
  const aad = textEncoder.encode(`pigeon-local-str-v1:${aadScope}`);
  const ct = aeadEncrypt(key, nonce, textEncoder.encode(plain), aad);
  const packed = new Uint8Array(24 + ct.length);
  packed.set(nonce, 0);
  packed.set(ct, 24);
  return LOCAL_ENC_PREFIX + b64(packed);
}

/**
 * 解密本地记录：
 * - 遇到 LOCAL_ENC_PREFIX 时必须使用有效 DEK 解密；
 * - 仅当 allowLegacyPlaintext !== false 时才允许读取升级前 v26.12.15 遗留明文行（NEW-P0-02）。
 */
export function decryptLocalString(
  dek: Uint8Array | null,
  stored: string,
  aadScope = "text",
  opts?: { allowLegacyPlaintext?: boolean },
): string {
  if (!stored.startsWith(LOCAL_ENC_PREFIX)) {
    if (opts?.allowLegacyPlaintext === false) {
      throw new LocalAttachmentIntegrityError(`预期加密记录（${aadScope}），但读取到未加密内容`);
    }
    return stored;
  }
  const key = requireValidDek(dek);
  const packed = decodeStrictLocalB64(stored.slice(LOCAL_ENC_PREFIX.length));
  if (packed.length < 24 + 16) throw new LocalAttachmentIntegrityError("本地加密记录长度损坏");
  const nonce = packed.subarray(0, 24);
  const ct = packed.subarray(24);
  const aad = textEncoder.encode(`pigeon-local-str-v1:${aadScope}`);
  let plainBytes: Uint8Array;
  try {
    plainBytes = aeadDecrypt(key, nonce, ct, aad);
  } catch {
    throw new LocalAttachmentIntegrityError("本地加密记录 AEAD 认证失败");
  }
  try {
    return textDecoder.decode(plainBytes);
  } catch {
    throw new LocalAttachmentIntegrityError("本地加密记录 UTF-8 编码损坏");
  }
}

export function isLocalEncryptedString(raw: string | null | undefined): boolean {
  return typeof raw === "string" && raw.startsWith(LOCAL_ENC_PREFIX);
}

function matchMagic(bytes: Uint8Array, magic: Uint8Array): boolean {
  return (
    bytes.length >= 4 &&
    bytes[0] === magic[0] &&
    bytes[1] === magic[1] &&
    bytes[2] === magic[2] &&
    bytes[3] === magic[3]
  );
}

export function hasLocalAttachmentMagicV2(bytes: Uint8Array): boolean {
  return bytes.length >= ATT_V2_HEADER_LEN && matchMagic(bytes, ATT_MAGIC_V2);
}

export function hasLocalAttachmentMagicV1(bytes: Uint8Array): boolean {
  return bytes.length >= 8 && matchMagic(bytes, ATT_MAGIC_V1);
}

export function hasLocalAttachmentMagic(bytes: Uint8Array): boolean {
  return hasLocalAttachmentMagicV2(bytes) || hasLocalAttachmentMagicV1(bytes);
}

/**
 * 将单个明文附件分片封装为 PGA2 自定界认证帧：
 * [4B "PGA2"][1B flags][4B u32_be chunkIdx][4B u32_be totalChunks][4B u32_be bodyLen][24B nonce][ct]
 * 缺少有效 DEK 时严格抛错，绝不落盘明文（NEW-P0-02, NEW-P1-05）。
 */
export function encryptLocalAttachmentChunk(
  dek: Uint8Array | null,
  storageId: string,
  chunkIdx: number,
  plainBytes: Uint8Array,
  totalChunks = 0,
): Uint8Array {
  const key = requireValidDek(dek);
  if (!Number.isInteger(chunkIdx) || chunkIdx < 0 || chunkIdx > 0xffffffff) {
    throw new LocalAttachmentIntegrityError("附件分片序号超出范围");
  }
  if (!Number.isInteger(totalChunks) || totalChunks < 0 || totalChunks > 0xffffffff) {
    throw new LocalAttachmentIntegrityError("附件总片数超出范围");
  }
  const flags = totalChunks > 0 && chunkIdx === totalChunks - 1 ? ATT_FLAG_FINAL : 0;
  const nonce = randomSeed(24);
  const aad = textEncoder.encode(`pigeon-local-att-v2:${storageId}:${chunkIdx}:${totalChunks}:${flags}`);
  const ct = aeadEncrypt(key, nonce, plainBytes, aad);
  const bodyLen = 24 + ct.length;
  if (bodyLen > MAX_AT_REST_FRAME_BODY_BYTES) {
    throw new LocalAttachmentIntegrityError("单分片密文超出最大帧长限制");
  }
  const frame = new Uint8Array(ATT_V2_HEADER_LEN + bodyLen);
  frame.set(ATT_MAGIC_V2, 0);
  frame[4] = flags;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(5, chunkIdx, false);
  view.setUint32(9, totalChunks, false);
  view.setUint32(13, bodyLen, false);
  frame.set(nonce, ATT_V2_HEADER_LEN);
  frame.set(ct, ATT_V2_HEADER_LEN + 24);
  return frame;
}

export interface DecryptChunkOptions {
  /** 为 true 时禁止将非魔数数据回落为旧明文（已迁移/新版附件必须开启，NEW-P1-05） */
  requireEncrypted?: boolean;
  /** 已知分片总数时校验帧内认证的 totalChunks 与末帧标记 */
  expectedTotalChunks?: number;
}

export interface DecryptedChunkMeta {
  plain: Uint8Array;
  format: LocalAttachmentFormat;
  isFinal: boolean;
  totalChunks: number;
}

/** 解析并认证单个本地附件分片，返回明文与帧元数据 */
export function decryptLocalAttachmentChunkDetailed(
  dek: Uint8Array | null,
  storageId: string,
  chunkIdx: number,
  storedBytes: Uint8Array,
  opts?: DecryptChunkOptions,
): DecryptedChunkMeta {
  if (matchMagic(storedBytes, ATT_MAGIC_V2)) {
    const key = requireValidDek(dek);
    if (storedBytes.length < ATT_V2_HEADER_LEN + 40) {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} PGA2 帧头不完整`);
    }
    const flags = storedBytes[4];
    const view = new DataView(storedBytes.buffer, storedBytes.byteOffset, storedBytes.byteLength);
    const frameIdx = view.getUint32(5, false);
    const frameTotal = view.getUint32(9, false);
    const bodyLen = view.getUint32(13, false);
    if (frameIdx !== chunkIdx) {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片序号不匹配：预期 ${chunkIdx}，实际 ${frameIdx}`);
    }
    if (bodyLen < 40 || bodyLen > MAX_AT_REST_FRAME_BODY_BYTES || storedBytes.length !== ATT_V2_HEADER_LEN + bodyLen) {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} PGA2 帧长异常`);
    }
    if (opts?.expectedTotalChunks && frameTotal > 0 && frameTotal !== opts.expectedTotalChunks) {
      throw new LocalAttachmentIntegrityError(
        `本地加密附件总片数不匹配：预期 ${opts.expectedTotalChunks}，实际 ${frameTotal}`,
      );
    }
    const nonce = storedBytes.subarray(ATT_V2_HEADER_LEN, ATT_V2_HEADER_LEN + 24);
    const ct = storedBytes.subarray(ATT_V2_HEADER_LEN + 24, ATT_V2_HEADER_LEN + bodyLen);
    const aad = textEncoder.encode(`pigeon-local-att-v2:${storageId}:${frameIdx}:${frameTotal}:${flags}`);
    let plain: Uint8Array;
    try {
      plain = aeadDecrypt(key, nonce, ct, aad);
    } catch {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} AEAD 认证失败`);
    }
    return {
      plain,
      format: "pga2",
      isFinal: (flags & ATT_FLAG_FINAL) !== 0,
      totalChunks: frameTotal,
    };
  }

  if (matchMagic(storedBytes, ATT_MAGIC_V1)) {
    const key = requireValidDek(dek);
    if (storedBytes.length < 8 + 40) {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} PGA1 帧头不完整`);
    }
    const view = new DataView(storedBytes.buffer, storedBytes.byteOffset, storedBytes.byteLength);
    const bodyLen = view.getUint32(4, false);
    if (bodyLen < 40 || bodyLen > MAX_AT_REST_FRAME_BODY_BYTES || storedBytes.length !== 8 + bodyLen) {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} 帧结构损坏`);
    }
    const nonce = storedBytes.subarray(8, 32);
    const ct = storedBytes.subarray(32, 8 + bodyLen);
    const aad = textEncoder.encode(`pigeon-local-att-v1:${storageId}:${chunkIdx}`);
    let plain: Uint8Array;
    try {
      plain = aeadDecrypt(key, nonce, ct, aad);
    } catch {
      throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} AEAD 认证失败`);
    }
    return {
      plain,
      format: "pga1",
      isFinal: false,
      totalChunks: 0,
    };
  }

  if (opts?.requireEncrypted) {
    throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${chunkIdx} 魔数缺失或已损坏，拒绝回落明文`);
  }
  return {
    plain: storedBytes,
    format: "plain",
    isFinal: false,
    totalChunks: 0,
  };
}

/** 兼容入口：解析单个静态加密附件分片帧 */
export function decryptLocalAttachmentChunk(
  dek: Uint8Array | null,
  storageId: string,
  chunkIdx: number,
  storedBytes: Uint8Array,
  opts?: DecryptChunkOptions,
): Uint8Array {
  return decryptLocalAttachmentChunkDetailed(dek, storageId, chunkIdx, storedBytes, opts).plain;
}

export interface StreamDecryptOptions {
  signal?: AbortSignal;
  /** 由可信元数据判定存储格式；"pga2"/"pga1" 时严禁因首字节损坏回落明文（NEW-P1-05） */
  format?: LocalAttachmentFormat;
  /** 强制要求加密格式（等价于禁止回落明文） */
  requireEncrypted?: boolean;
  /** 预期明文总字节数（用于检出整帧截尾） */
  expectedPlainSize?: number;
  /** 预期明文 SHA-256 十六进制摘要（用于整文件完整性校验） */
  expectedSha256?: string;
  /** 预期分片总数 */
  expectedTotalChunks?: number;
  /** 可选异步单帧解密器（供原生 Tauri Rust 驻留 localDek 解密 PGA2/PGA1 帧，JS 侧零接触 DEK） */
  decryptFrame?: (
    storageId: string,
    chunkIdx: number,
    frameBytes: Uint8Array,
    opts?: DecryptChunkOptions,
  ) => Promise<DecryptedChunkMeta>;
}

/**
 * 流式顺序读取并认证解密本地附件：
 * - 根据可信元数据确定格式，已加密/已迁移文件绝不因魔数损坏回落为明文
 * - 校验每帧长度上界、序号连续性、PGA2 末帧标记与总片数，并在结尾校验明文总长度与 SHA-256（NEW-P1-05）
 * - 每次回调仅持有单个分片明文，恒定内存
 */
export async function streamDecryptLocalAttachment(
  storageId: string,
  dek: Uint8Array | null,
  readSlice: (offset: number, length: number) => Promise<{ bytes: Uint8Array; totalSize: number; eof: boolean }>,
  onPlainChunk: (plain: Uint8Array, index: number) => Promise<void> | void,
  optsOrSignal?: AbortSignal | StreamDecryptOptions,
): Promise<number> {
  const opts: StreamDecryptOptions =
    optsOrSignal && typeof (optsOrSignal as AbortSignal).aborted === "boolean"
      ? { signal: optsOrSignal as AbortSignal }
      : ((optsOrSignal as StreamDecryptOptions | undefined) ?? {});

  const { signal, expectedPlainSize, expectedSha256, expectedTotalChunks, decryptFrame } = opts;
  const requireEncrypted = opts.requireEncrypted === true || opts.format === "pga2" || opts.format === "pga1";
  const hasher = expectedSha256 ? sha256.create() : null;

  const probe = await readSlice(0, ATT_V2_HEADER_LEN);
  if (probe.totalSize === 0) {
    // NEW-P1-05: 强制加密模式（含 PGA2 空文件的 57 B 认证终帧）下，0 字节表示认证帧整体丢失，必须严格抛错！
    if (requireEncrypted) {
      throw new LocalAttachmentIntegrityError("本地加密附件缺少认证帧（文件为空或遭整体截断）");
    }
    if (expectedPlainSize !== undefined && expectedPlainSize !== 0) {
      throw new LocalAttachmentIntegrityError(
        `本地附件长度为 0，与预期 ${expectedPlainSize} 字节不符（可能已被截断）`,
      );
    }
    if (hasher && expectedSha256) {
      const actualHex = bytesToHex(hasher.digest());
      if (actualHex !== expectedSha256.toLowerCase()) {
        throw new LocalAttachmentIntegrityError("空附件 SHA-256 校验不匹配");
      }
    }
    return 0;
  }

  // 根据可信元数据或头部魔数决定解析格式
  let mode: LocalAttachmentFormat;
  if (opts.format === "plain") {
    mode = "plain";
  } else if (matchMagic(probe.bytes, ATT_MAGIC_V2)) {
    mode = "pga2";
  } else if (matchMagic(probe.bytes, ATT_MAGIC_V1)) {
    if (opts.format === "pga2") {
      throw new LocalAttachmentIntegrityError("附件格式降级：预期 PGA2，实际读取到 PGA1");
    }
    mode = "pga1";
  } else {
    if (requireEncrypted) {
      throw new LocalAttachmentIntegrityError("本地加密附件帧头损坏或魔数无效，已拒绝降级为明文");
    }
    mode = "plain";
  }

  if (mode === "plain") {
    let offset = 0;
    let idx = 0;
    while (offset < probe.totalSize) {
      if (signal?.aborted) throw new Error("已取消读取附件");
      const slice = await readSlice(offset, 256 * 1024);
      if (slice.bytes.byteLength === 0) break;
      if (hasher) hasher.update(slice.bytes);
      await onPlainChunk(slice.bytes, idx++);
      offset += slice.bytes.byteLength;
      if (slice.eof) break;
    }
    if (offset !== probe.totalSize) {
      throw new LocalAttachmentIntegrityError(`本地附件读取不完整：预期 ${probe.totalSize} 字节，实际 ${offset} 字节`);
    }
    if (expectedPlainSize !== undefined && offset !== expectedPlainSize) {
      throw new LocalAttachmentIntegrityError(`本地附件长度不符：预期 ${expectedPlainSize} 字节，实际 ${offset} 字节`);
    }
    if (hasher && expectedSha256) {
      const actualHex = bytesToHex(hasher.digest());
      if (actualHex !== expectedSha256.toLowerCase()) {
        throw new LocalAttachmentIntegrityError("本地附件 SHA-256 完整性校验失败");
      }
    }
    return offset;
  }

  const key = decryptFrame ? null : requireValidDek(dek);
  let offset = 0;
  let idx = 0;
  let plainTotal = 0;
  let seenFinal = false;
  let declaredTotalChunks = 0;

  while (offset < probe.totalSize) {
    if (signal?.aborted) throw new Error("已取消读取附件");
    if (mode === "pga2") {
      if (seenFinal) {
        throw new LocalAttachmentIntegrityError(`本地加密附件末帧之后存在多余尾随数据（offset=${offset}）`);
      }
      const hdr = await readSlice(offset, ATT_V2_HEADER_LEN);
      if (hdr.bytes.byteLength < ATT_V2_HEADER_LEN || !matchMagic(hdr.bytes, ATT_MAGIC_V2)) {
        throw new LocalAttachmentIntegrityError(`本地附件 PGA2 帧头损坏（offset=${offset}）`);
      }
      const flags = hdr.bytes[4];
      const view = new DataView(hdr.bytes.buffer, hdr.bytes.byteOffset, hdr.bytes.byteLength);
      const frameIdx = view.getUint32(5, false);
      const frameTotal = view.getUint32(9, false);
      const bodyLen = view.getUint32(13, false);
      if (frameIdx !== idx) {
        throw new LocalAttachmentIntegrityError(`本地附件帧序号错乱：预期 ${idx}，实际 ${frameIdx}`);
      }
      if (idx === 0) {
        declaredTotalChunks = frameTotal;
      } else if (frameTotal !== declaredTotalChunks) {
        throw new LocalAttachmentIntegrityError(`本地附件总片数声明不一致（index=${idx}）`);
      }
      if (bodyLen < 40 || bodyLen > MAX_AT_REST_FRAME_BODY_BYTES || offset + ATT_V2_HEADER_LEN + bodyLen > probe.totalSize) {
        throw new LocalAttachmentIntegrityError(`本地附件帧长度异常或超出限制（index=${idx}, bodyLen=${bodyLen}）`);
      }
      const body = new Uint8Array(bodyLen);
      let filled = 0;
      while (filled < bodyLen) {
        if (signal?.aborted) throw new Error("已取消读取附件");
        const want = Math.min(512 * 1024, bodyLen - filled);
        const part = await readSlice(offset + ATT_V2_HEADER_LEN + filled, want);
        if (part.bytes.byteLength === 0) throw new LocalAttachmentIntegrityError("本地附件读取提前结束");
        body.set(part.bytes, filled);
        filled += part.bytes.byteLength;
      }
      let plain: Uint8Array;
      if (decryptFrame) {
        const frameBytes = new Uint8Array(ATT_V2_HEADER_LEN + bodyLen);
        frameBytes.set(hdr.bytes, 0);
        frameBytes.set(body, ATT_V2_HEADER_LEN);
        const detail = await decryptFrame(storageId, idx, frameBytes, {
          requireEncrypted: true,
          expectedTotalChunks: declaredTotalChunks > 0 ? declaredTotalChunks : expectedTotalChunks,
        });
        plain = detail.plain;
      } else {
        const nonce = body.subarray(0, 24);
        const ct = body.subarray(24);
        const aad = textEncoder.encode(`pigeon-local-att-v2:${storageId}:${frameIdx}:${frameTotal}:${flags}`);
        try {
          plain = aeadDecrypt(key!, nonce, ct, aad);
        } catch {
          throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${idx} AEAD 认证失败`);
        }
      }
      if (hasher) hasher.update(plain);
      await onPlainChunk(plain, idx);
      plainTotal += plain.byteLength;
      offset += ATT_V2_HEADER_LEN + bodyLen;
      if ((flags & ATT_FLAG_FINAL) !== 0) {
        seenFinal = true;
      }
      idx += 1;
    } else {
      // PGA1 兼容解密路径
      const hdr = await readSlice(offset, 8);
      if (hdr.bytes.byteLength < 8 || !matchMagic(hdr.bytes, ATT_MAGIC_V1)) {
        throw new LocalAttachmentIntegrityError(`本地附件帧头损坏（offset=${offset}）`);
      }
      const view = new DataView(hdr.bytes.buffer, hdr.bytes.byteOffset, hdr.bytes.byteLength);
      const bodyLen = view.getUint32(4, false);
      if (bodyLen < 40 || bodyLen > MAX_AT_REST_FRAME_BODY_BYTES || offset + 8 + bodyLen > probe.totalSize) {
        throw new LocalAttachmentIntegrityError(`本地附件帧长度异常（index=${idx}）`);
      }
      const body = new Uint8Array(bodyLen);
      let filled = 0;
      while (filled < bodyLen) {
        if (signal?.aborted) throw new Error("已取消读取附件");
        const want = Math.min(512 * 1024, bodyLen - filled);
        const part = await readSlice(offset + 8 + filled, want);
        if (part.bytes.byteLength === 0) throw new LocalAttachmentIntegrityError("本地附件读取提前结束");
        body.set(part.bytes, filled);
        filled += part.bytes.byteLength;
      }
      let plain: Uint8Array;
      if (decryptFrame) {
        const frameBytes = new Uint8Array(8 + bodyLen);
        frameBytes.set(hdr.bytes, 0);
        frameBytes.set(body, 8);
        const detail = await decryptFrame(storageId, idx, frameBytes, {
          requireEncrypted: true,
          expectedTotalChunks,
        });
        plain = detail.plain;
      } else {
        const nonce = body.subarray(0, 24);
        const ct = body.subarray(24);
        const aad = textEncoder.encode(`pigeon-local-att-v1:${storageId}:${idx}`);
        try {
          plain = aeadDecrypt(key!, nonce, ct, aad);
        } catch {
          throw new LocalAttachmentIntegrityError(`本地加密附件分片 #${idx} AEAD 认证失败`);
        }
      }
      if (hasher) hasher.update(plain);
      await onPlainChunk(plain, idx);
      plainTotal += plain.byteLength;
      offset += 8 + bodyLen;
      idx += 1;
    }
  }

  // 尾部截断与完整度核验（NEW-P1-05）
  if (mode === "pga2") {
    if (!seenFinal) {
      throw new LocalAttachmentIntegrityError(`本地加密附件缺少认证终帧（仅读到 ${idx} 帧）`);
    }
    if (declaredTotalChunks > 0 && idx !== declaredTotalChunks) {
      throw new LocalAttachmentIntegrityError(
        `本地加密附件遭整帧截断：预期 ${declaredTotalChunks} 帧，仅读到 ${idx} 帧`,
      );
    }
    if (expectedTotalChunks !== undefined && idx !== expectedTotalChunks) {
      throw new LocalAttachmentIntegrityError(
        `本地加密附件帧数不完整：预期 ${expectedTotalChunks} 帧，仅读到 ${idx} 帧`,
      );
    }
  } else if (expectedTotalChunks !== undefined && idx !== expectedTotalChunks) {
    throw new LocalAttachmentIntegrityError(
      `本地加密附件帧数不完整：预期 ${expectedTotalChunks} 帧，仅读到 ${idx} 帧`,
    );
  }
  if (expectedPlainSize !== undefined && plainTotal !== expectedPlainSize) {
    throw new LocalAttachmentIntegrityError(
      `本地加密附件明文长度不符：预期 ${expectedPlainSize} 字节，实际 ${plainTotal} 字节`,
    );
  }
  if (hasher && expectedSha256) {
    const actualHex = bytesToHex(hasher.digest());
    if (actualHex !== expectedSha256.toLowerCase()) {
      throw new LocalAttachmentIntegrityError("本地加密附件整文件 SHA-256 校验失败");
    }
  }
  return plainTotal;
}
