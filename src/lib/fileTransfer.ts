// PigeonFile v1：无大小上限的流式分片端到端加密文件传输协议
// - 按 256 KB 切片流式读取，逐片 XChaCha20-Poly1305 AEAD 加密
// - AAD 严格绑定 fileId + 片号 + 总片数 + 整文件 SHA-256，防止分片乱序、截断或跨文件拼接
// - 元信息（manifest）与分片均经 PigeonSeal v2 / OpenPGP 端到端加密签名传输，兼容 Cloudflare / Vercel / 经典中继 / 离线文件
import { sha256 } from "@noble/hashes/sha2.js";
import { b64, toHex, unb64 } from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";

/** 单片原始字节大小：192 KB（三层封装后约 ~455 KB / ~76 块，同时适配 CF WS 1 MiB、Vercel 4.5 MB 与 pigeon-relay 128×8KB） */
export const FILE_CHUNK_SIZE = 192 * 1024;

/** 网络传输文件分片时使用的外层信封块尺寸（每 256 KB 片约 58–62 块，不受用户离线短信 blockSize 影响） */
export const NET_FILE_BLOCK_SIZE = 6000;

/** 聊天消息体中用于标识附件描述符的轻量前缀（绝不把二进制内容塞进 messages.body） */
export const ATTACHMENT_MESSAGE_PREFIX = "__PIGEON_ATTACHMENT_V1__:";

const textEncoder = new TextEncoder();

export interface AttachmentDescriptor {
  fileId: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
  totalChunks: number;
  caption?: string;
}

export interface FileManifestPayload {
  kind: "pigeon-file-manifest";
  v: 1;
  fileId: string;
  name: string;
  mime: string;
  size: number;
  chunkSize: number;
  totalChunks: number;
  sha256: string;
  fileKeyB64: string;
  caption?: string;
}

export interface FileChunkPayload {
  kind: "pigeon-file-chunk";
  v: 1;
  fileId: string;
  idx: number;
  totalChunks: number;
  nonceB64: string;
  ctB64: string;
}

export interface OfflineEncryptedChunk {
  idx: number;
  nonceB64: string;
  ctB64: string;
}

export interface OfflineEncryptedFileEnvelope {
  kind: "pigeon-offline-file";
  v: 1;
  manifestBlocks: string[];
  chunks: OfflineEncryptedChunk[];
}

export function generateFileId(): string {
  return toHex(randomSeed(16));
}

export function generateFileKey(): Uint8Array {
  return randomSeed(32);
}

export function isValidFileId(id: string): boolean {
  return /^[0-9a-f]{16,64}$/.test(id);
}

export function sanitizeFileName(raw: string): string {
  const base = (raw ?? "").split(/[/\\]+/).filter(Boolean).pop() ?? "";
  const cleaned = base
    .replace(/[\u0000-\u001f<>:"/\\|?*]+/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/^\.+/, "")
    .trim()
    .slice(0, 180);
  return cleaned || "file.bin";
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function isImageMime(mime: string, name?: string): boolean {
  const m = (mime ?? "").toLowerCase();
  if (m.startsWith("image/") && !m.includes("svg")) return true;
  if (name) {
    return /\.(png|jpe?g|gif|webp|avif|bmp|heic|heif)$/i.test(name);
  }
  return false;
}

export function totalChunksForSize(size: number, chunkSize = FILE_CHUNK_SIZE): number {
  if (size <= 0) return 1;
  return Math.ceil(size / chunkSize);
}

export async function readSliceBytes(source: Blob | Uint8Array, offset: number, length: number): Promise<Uint8Array> {
  if (source instanceof Uint8Array) {
    return source.subarray(offset, Math.min(source.byteLength, offset + length));
  }
  const slice = source.slice(offset, Math.min(source.size, offset + length));
  const buf = await slice.arrayBuffer();
  return new Uint8Array(buf);
}

export function sourceByteLength(source: Blob | Uint8Array): number {
  return source instanceof Uint8Array ? source.byteLength : source.size;
}

/** 增量流式计算整文件 SHA-256（固定 ~256 KB 内存，支持任意超大文件） */
export async function hashSourceStreaming(
  source: Blob | Uint8Array,
  chunkSize = FILE_CHUNK_SIZE,
): Promise<string> {
  const hasher = sha256.create();
  const total = sourceByteLength(source);
  for (let offset = 0; offset < total; offset += chunkSize) {
    const slice = await readSliceBytes(source, offset, chunkSize);
    hasher.update(slice);
  }
  return toHex(hasher.digest());
}

export function fileChunkAad(fileId: string, idx: number, totalChunks: number, fileSha256: string): Uint8Array {
  return textEncoder.encode(`pigeon-file-v1:${fileId}:${idx}/${totalChunks}:${fileSha256.toLowerCase()}`);
}

export function encryptFileChunk(opts: {
  fileKey: Uint8Array;
  fileId: string;
  idx: number;
  totalChunks: number;
  fileSha256: string;
  plaintext: Uint8Array;
}): { nonceB64: string; ctB64: string } {
  const nonce = randomSeed(24);
  const aad = fileChunkAad(opts.fileId, opts.idx, opts.totalChunks, opts.fileSha256);
  const ct = aeadEncrypt(opts.fileKey, nonce, opts.plaintext, aad);
  return { nonceB64: b64(nonce), ctB64: b64(ct) };
}

export function decryptFileChunk(opts: {
  fileKey: Uint8Array;
  fileId: string;
  idx: number;
  totalChunks: number;
  fileSha256: string;
  nonceB64: string;
  ctB64: string;
}): Uint8Array {
  const nonce = unb64(opts.nonceB64);
  if (nonce.byteLength !== 24) {
    throw new Error("文件分片 nonce 长度非法");
  }
  const ct = unb64(opts.ctB64);
  const aad = fileChunkAad(opts.fileId, opts.idx, opts.totalChunks, opts.fileSha256);
  return aeadDecrypt(opts.fileKey, nonce, ct, aad);
}

export function encodeAttachmentMessage(desc: AttachmentDescriptor): string {
  return ATTACHMENT_MESSAGE_PREFIX + JSON.stringify(desc);
}

export function parseAttachmentMessage(body: string): AttachmentDescriptor | null {
  if (!body || !body.startsWith(ATTACHMENT_MESSAGE_PREFIX)) return null;
  try {
    const parsed = JSON.parse(body.slice(ATTACHMENT_MESSAGE_PREFIX.length)) as Partial<AttachmentDescriptor>;
    if (
      typeof parsed.fileId !== "string" ||
      !isValidFileId(parsed.fileId) ||
      typeof parsed.name !== "string" ||
      typeof parsed.size !== "number" ||
      typeof parsed.sha256 !== "string" ||
      typeof parsed.totalChunks !== "number"
    ) {
      return null;
    }
    return {
      fileId: parsed.fileId,
      name: sanitizeFileName(parsed.name),
      mime: typeof parsed.mime === "string" && parsed.mime ? parsed.mime : "application/octet-stream",
      size: Math.max(0, parsed.size),
      sha256: parsed.sha256.toLowerCase(),
      totalChunks: Math.max(1, Math.floor(parsed.totalChunks)),
      ...(typeof parsed.caption === "string" && parsed.caption.trim() ? { caption: parsed.caption.trim() } : {}),
    };
  } catch {
    return null;
  }
}

export function parseFileControlPayload(text: string): FileManifestPayload | FileChunkPayload | null {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{")) return null;
  if (!trimmed.includes('"pigeon-file-manifest"') && !trimmed.includes('"pigeon-file-chunk"')) {
    return null;
  }
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    if (obj.v !== 1 || typeof obj.fileId !== "string" || !isValidFileId(obj.fileId)) {
      return null;
    }
    if (obj.kind === "pigeon-file-manifest") {
      if (
        typeof obj.name !== "string" ||
        typeof obj.size !== "number" ||
        !Number.isFinite(obj.size) ||
        obj.size < 0 ||
        typeof obj.chunkSize !== "number" ||
        obj.chunkSize <= 0 ||
        typeof obj.totalChunks !== "number" ||
        !Number.isInteger(obj.totalChunks) ||
        obj.totalChunks < 1 ||
        typeof obj.sha256 !== "string" ||
        !/^[0-9a-f]{64}$/i.test(obj.sha256) ||
        typeof obj.fileKeyB64 !== "string"
      ) {
        return null;
      }
      const keyBytes = unb64(obj.fileKeyB64);
      if (keyBytes.byteLength !== 32) return null;
      return {
        kind: "pigeon-file-manifest",
        v: 1,
        fileId: obj.fileId,
        name: sanitizeFileName(obj.name),
        mime: typeof obj.mime === "string" && obj.mime ? obj.mime : "application/octet-stream",
        size: obj.size,
        chunkSize: obj.chunkSize,
        totalChunks: obj.totalChunks,
        sha256: obj.sha256.toLowerCase(),
        fileKeyB64: obj.fileKeyB64,
        ...(typeof obj.caption === "string" && obj.caption.trim() ? { caption: obj.caption.trim() } : {}),
      };
    }
    if (obj.kind === "pigeon-file-chunk") {
      if (
        typeof obj.idx !== "number" ||
        !Number.isInteger(obj.idx) ||
        obj.idx < 0 ||
        typeof obj.totalChunks !== "number" ||
        !Number.isInteger(obj.totalChunks) ||
        obj.totalChunks < 1 ||
        obj.idx >= obj.totalChunks ||
        typeof obj.nonceB64 !== "string" ||
        typeof obj.ctB64 !== "string"
      ) {
        return null;
      }
      return {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: obj.fileId,
        idx: obj.idx,
        totalChunks: obj.totalChunks,
        nonceB64: obj.nonceB64,
        ctB64: obj.ctB64,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function buildOfflineCipherFile(
  manifestBlocks: string[],
  chunks: OfflineEncryptedChunk[],
): string {
  const env: OfflineEncryptedFileEnvelope = {
    kind: "pigeon-offline-file",
    v: 1,
    manifestBlocks,
    chunks,
  };
  return JSON.stringify(env);
}

export function parseOfflineCipherFile(raw: string): OfflineEncryptedFileEnvelope {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("不是有效的密鸽加密文件（JSON 格式损坏）");
  }
  const obj = parsed as Partial<OfflineEncryptedFileEnvelope>;
  if (
    obj?.kind !== "pigeon-offline-file" ||
    obj.v !== 1 ||
    !Array.isArray(obj.manifestBlocks) ||
    obj.manifestBlocks.length === 0 ||
    !Array.isArray(obj.chunks) ||
    obj.chunks.length === 0
  ) {
    throw new Error("加密文件格式无效或缺少必要密文分片");
  }
  for (const c of obj.chunks) {
    if (
      typeof c?.idx !== "number" ||
      !Number.isInteger(c.idx) ||
      c.idx < 0 ||
      typeof c.nonceB64 !== "string" ||
      typeof c.ctB64 !== "string"
    ) {
      throw new Error("加密文件包含损坏的分片记录");
    }
  }
  return obj as OfflineEncryptedFileEnvelope;
}
