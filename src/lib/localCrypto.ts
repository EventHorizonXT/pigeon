// 本地静态加密工具（P1-05）：
// - 从已解锁的长期抗量子签名密钥派生 32 字节本地数据加密密钥（localDek）
// - 改密仅重新封装 PQ 密钥环而不改变签名种子，预钥轮换也不改变签名种子，因此历史本地密文始终可读
// - 锁定时立即覆零并丢弃内存中的 localDek；抹除销毁身份密钥即实现全库与附件的加密擦除
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { b64, unb64, type PqKeyring } from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";

export const LOCAL_ENC_PREFIX = "__PIGEON_LOCAL_V1__:";
const ATT_MAGIC = new Uint8Array([0x50, 0x47, 0x41, 0x31]); // "PGA1"
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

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

export function encryptLocalString(dek: Uint8Array | null, plain: string, aadScope = "text"): string {
  if (!dek) return plain;
  const nonce = randomSeed(24);
  const aad = textEncoder.encode(`pigeon-local-str-v1:${aadScope}`);
  const ct = aeadEncrypt(dek, nonce, textEncoder.encode(plain), aad);
  const packed = new Uint8Array(24 + ct.length);
  packed.set(nonce, 0);
  packed.set(ct, 24);
  return LOCAL_ENC_PREFIX + b64(packed);
}

export function decryptLocalString(dek: Uint8Array | null, stored: string, aadScope = "text"): string {
  if (!stored.startsWith(LOCAL_ENC_PREFIX)) return stored;
  if (!dek) throw new Error("本地数据密钥未解锁，无法读取加密记录");
  const packed = unb64(stored.slice(LOCAL_ENC_PREFIX.length));
  if (packed.length < 24 + 16) throw new Error("本地加密记录长度损坏");
  const nonce = packed.subarray(0, 24);
  const ct = packed.subarray(24);
  const aad = textEncoder.encode(`pigeon-local-str-v1:${aadScope}`);
  return textDecoder.decode(aeadDecrypt(dek, nonce, ct, aad));
}

export function isLocalEncryptedString(raw: string | null | undefined): boolean {
  return typeof raw === "string" && raw.startsWith(LOCAL_ENC_PREFIX);
}

/** 将单个明文附件分片封装为自定界静态加密帧：[4B "PGA1"][4B u32_be(24+ctLen)][24B nonce][ct] */
export function encryptLocalAttachmentChunk(
  dek: Uint8Array | null,
  storageId: string,
  chunkIdx: number,
  plainBytes: Uint8Array,
): Uint8Array {
  if (!dek) return plainBytes;
  const nonce = randomSeed(24);
  const aad = textEncoder.encode(`pigeon-local-att-v1:${storageId}:${chunkIdx}`);
  const ct = aeadEncrypt(dek, nonce, plainBytes, aad);
  const bodyLen = 24 + ct.length;
  const frame = new Uint8Array(8 + bodyLen);
  frame.set(ATT_MAGIC, 0);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(4, bodyLen, false);
  frame.set(nonce, 8);
  frame.set(ct, 32);
  return frame;
}

export function hasLocalAttachmentMagic(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 8 &&
    bytes[0] === ATT_MAGIC[0] &&
    bytes[1] === ATT_MAGIC[1] &&
    bytes[2] === ATT_MAGIC[2] &&
    bytes[3] === ATT_MAGIC[3]
  );
}

/** 解析单个静态加密附件分片帧（兼容历史明文分片） */
export function decryptLocalAttachmentChunk(
  dek: Uint8Array | null,
  storageId: string,
  chunkIdx: number,
  storedBytes: Uint8Array,
): Uint8Array {
  if (!hasLocalAttachmentMagic(storedBytes)) {
    return storedBytes;
  }
  if (!dek) throw new Error("本地数据密钥未解锁，无法读取加密附件");
  const view = new DataView(storedBytes.buffer, storedBytes.byteOffset, storedBytes.byteLength);
  const bodyLen = view.getUint32(4, false);
  if (storedBytes.length !== 8 + bodyLen || bodyLen < 24 + 16) {
    throw new Error(`本地加密附件分片 #${chunkIdx} 帧结构损坏`);
  }
  const nonce = storedBytes.subarray(8, 32);
  const ct = storedBytes.subarray(32, 8 + bodyLen);
  const aad = textEncoder.encode(`pigeon-local-att-v1:${storageId}:${chunkIdx}`);
  return aeadDecrypt(dek, nonce, ct, aad);
}

/**
 * 流式顺序读取并解密本地附件（自动兼容 PGA1 静态加密帧与历史未加密明文）。
 * 每次回调仅持有单个分片明文，恒定内存。
 */
export async function streamDecryptLocalAttachment(
  storageId: string,
  dek: Uint8Array | null,
  readSlice: (offset: number, length: number) => Promise<{ bytes: Uint8Array; totalSize: number; eof: boolean }>,
  onPlainChunk: (plain: Uint8Array, index: number) => Promise<void> | void,
  signal?: AbortSignal,
): Promise<number> {
  const probe = await readSlice(0, 8);
  if (probe.totalSize === 0) return 0;

  if (!hasLocalAttachmentMagic(probe.bytes)) {
    // 兼容历史明文附件
    let offset = 0;
    let idx = 0;
    while (offset < probe.totalSize) {
      if (signal?.aborted) throw new Error("已取消读取附件");
      const slice = await readSlice(offset, 256 * 1024);
      if (slice.bytes.byteLength === 0) break;
      await onPlainChunk(slice.bytes, idx++);
      offset += slice.bytes.byteLength;
      if (slice.eof) break;
    }
    return offset;
  }

  if (!dek) throw new Error("本地数据密钥未解锁，无法解密本地附件");
  let offset = 0;
  let idx = 0;
  let plainTotal = 0;
  while (offset < probe.totalSize) {
    if (signal?.aborted) throw new Error("已取消读取附件");
    const hdr = await readSlice(offset, 8);
    if (hdr.bytes.byteLength < 8 || !hasLocalAttachmentMagic(hdr.bytes)) {
      throw new Error(`本地附件帧头损坏（offset=${offset}）`);
    }
    const view = new DataView(hdr.bytes.buffer, hdr.bytes.byteOffset, hdr.bytes.byteLength);
    const bodyLen = view.getUint32(4, false);
    if (bodyLen < 40 || offset + 8 + bodyLen > probe.totalSize) {
      throw new Error(`本地附件帧长度异常（index=${idx}）`);
    }
    const body = new Uint8Array(bodyLen);
    let filled = 0;
    while (filled < bodyLen) {
      const want = Math.min(512 * 1024, bodyLen - filled);
      const part = await readSlice(offset + 8 + filled, want);
      if (part.bytes.byteLength === 0) throw new Error("本地附件读取提前结束");
      body.set(part.bytes, filled);
      filled += part.bytes.byteLength;
    }
    const nonce = body.subarray(0, 24);
    const ct = body.subarray(24);
    const aad = textEncoder.encode(`pigeon-local-att-v1:${storageId}:${idx}`);
    const plain = aeadDecrypt(dek, nonce, ct, aad);
    await onPlainChunk(plain, idx);
    plainTotal += plain.byteLength;
    offset += 8 + bodyLen;
    idx += 1;
  }
  return plainTotal;
}
