// PigeonFile v1：流式分片端到端加密文件传输协议
// - 按 192 KiB 切片流式读取，逐片 XChaCha20-Poly1305 AEAD 加密
// - AAD 严格绑定 fileId + 片号 + 总片数 + 整文件 SHA-256，防止分片乱序、截断或跨文件拼接
// - 元信息（manifest）与分片均经 PigeonSeal v2 / OpenPGP 端到端加密签名传输，兼容 Cloudflare / Vercel / 经典中继 / 离线流式 .pigeon-file
import { sha256 } from "@noble/hashes/sha2.js";
import { b64, toHex, unb64 } from "./bundle";
import { aeadDecrypt, aeadEncrypt, randomSeed } from "./pq";

/** 单片原始字节大小：192 KiB（三层封装后约 ~508 KB / ~62–66 块，适配 CF/Vercel/经典中继 1 MiB 基准） */
export const FILE_CHUNK_SIZE = 192 * 1024;

/** 网络传输文件分片时使用的外层信封块尺寸（每 192 KiB 片约 62–66 块，不受用户离线短信 blockSize 影响） */
export const NET_FILE_BLOCK_SIZE = 6000;

/** 聊天消息体中用于标识附件描述符的轻量前缀（绝不把二进制内容塞进 messages.body） */
export const ATTACHMENT_MESSAGE_PREFIX = "__PIGEON_ATTACHMENT_V1__:";

/** 原生与协议允许的最大分片数（192 KiB × 1,000,000 ≈ 183.1 GiB） */
export const MAX_FILE_CHUNKS = 1_000_000;

/** 旧版整包 JSON 离线文件最大允许直接读入文本的体积上限（32 MiB；超过请使用流式 PF1 离线格式） */
const MAX_LEGACY_OFFLINE_JSON_BYTES = 32 * 1024 * 1024;

const textEncoder = new TextEncoder();

export interface AttachmentDescriptor {
  fileId: string;
  /** 本地隔离存储槽 ID（按发送者 + fileId 派生，防止跨发送者碰撞，P1-10） */
  storageId?: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
  totalChunks: number;
  caption?: string;
  /** P1-13: 离线导出落地方式（native/fsa 为已确认落盘，blob-download 为仅触发浏览器下载） */
  deliveryKind?: "native" | "fsa" | "blob-download";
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

/** 按发送者指纹、会话范围、清单摘要与 fileId 派生本地唯一隔离存储 ID（32 位小写十六进制，P1-10） */
export function deriveLocalStorageId(
  senderFpr: string,
  fileId: string,
  scope?: { conversationKey?: string | null; manifestSha256?: string | null },
): string {
  const norm = senderFpr.toLowerCase().replace(/\s+/g, "");
  if (scope?.conversationKey || scope?.manifestSha256) {
    const conv = (scope.conversationKey ?? "").trim();
    const sha = (scope.manifestSha256 ?? "").trim().toLowerCase();
    return toHex(sha256(textEncoder.encode(`pigeon-att-slot-v2:${norm}:${conv}:${fileId}:${sha}`))).slice(0, 32);
  }
  return toHex(sha256(textEncoder.encode(`pigeon-att-slot-v1:${norm}:${fileId}`))).slice(0, 32);
}

const WINDOWS_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (textEncoder.encode(input).byteLength <= maxBytes) return input;
  let out = "";
  let used = 0;
  for (const ch of input) {
    const b = textEncoder.encode(ch).byteLength;
    if (used + b > maxBytes) break;
    out += ch;
    used += b;
  }
  return out;
}

/** 严格文件名清洗：NFC 规范化、去路径/控制字符/BiDi 字符、防 Windows 保留设备名、按 UTF-8 字节截断保留扩展名（P2-04） */
export function sanitizeFileName(raw: string, maxUtf8Bytes = 180): string {
  const normalized = (raw ?? "").normalize("NFC");
  const base = normalized.split(/[/\\]+/).filter((seg) => seg.trim().length > 0).pop() ?? "";
  let cleaned = base
    // 剔除 ASCII 控制字符与 Unicode BiDi 方向欺骗字符
    .replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]+/g, "")
    .replace(/[<>:"/\\|?*]+/g, "_")
    .replace(/\.{2,}/g, ".")
    .trim()
    .replace(/^[\s.]+|[\s.]+$/g, "");

  if (!cleaned || cleaned === "." || cleaned === "..") {
    return "file.bin";
  }
  if (WINDOWS_RESERVED_RE.test(cleaned)) {
    cleaned = `_${cleaned}`;
  }

  // 按 UTF-8 字节上限截断，同时尽量保留扩展名
  if (textEncoder.encode(cleaned).byteLength > maxUtf8Bytes) {
    const dot = cleaned.lastIndexOf(".");
    if (dot > 0 && dot < cleaned.length - 1) {
      const ext = cleaned.slice(dot);
      const extBytes = textEncoder.encode(ext).byteLength;
      if (extBytes < maxUtf8Bytes - 8 && extBytes <= 24) {
        const stem = truncateUtf8Bytes(cleaned.slice(0, dot), maxUtf8Bytes - extBytes).replace(/[\s.]+$/g, "");
        cleaned = (stem || "file") + ext;
      } else {
        cleaned = truncateUtf8Bytes(cleaned, maxUtf8Bytes);
      }
    } else {
      cleaned = truncateUtf8Bytes(cleaned, maxUtf8Bytes);
    }
  }

  cleaned = cleaned.replace(/^[\s.]+|[\s.]+$/g, "");
  return cleaned || "file.bin";
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const SAFE_RASTER_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "image/avif",
  "image/bmp",
  "image/heic",
  "image/heif",
  "image/x-icon",
  "image/vnd.microsoft.icon",
]);

/** 判断是否为安全位图图片：显式 SVG 一律先拒绝，仅在未知 MIME 时回退扩展名判断（P2-03） */
export function isImageMime(mime: string, name?: string): boolean {
  const m = (mime ?? "").split(";")[0].trim().toLowerCase();
  if (m.includes("svg")) return false;
  if (m && m !== "application/octet-stream") {
    return SAFE_RASTER_MIMES.has(m);
  }
  if (name) {
    return /\.(png|jpe?g|gif|webp|avif|bmp|heic|heif)$/i.test(name);
  }
  return false;
}

/** 通过文件魔数校验是否为安全位图（防 SVG/HTML 伪装成 .png，P2-03） */
export function isSafeRasterImageBytes(head: Uint8Array): boolean {
  if (head.byteLength < 4) return false;
  // PNG: 89 50 4E 47
  if (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) return true;
  // JPEG: FF D8 FF
  if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return true;
  // GIF: GIF87a / GIF89a
  if (head[0] === 0x47 && head[1] === 0x49 && head[2] === 0x46 && head[3] === 0x38) return true;
  // BMP: BM
  if (head[0] === 0x42 && head[1] === 0x4d) return true;
  // WEBP: RIFF....WEBP
  if (
    head.byteLength >= 12 &&
    head[0] === 0x52 && head[1] === 0x49 && head[2] === 0x46 && head[3] === 0x46 &&
    head[8] === 0x57 && head[9] === 0x45 && head[10] === 0x42 && head[11] === 0x50
  ) {
    return true;
  }
  // AVIF / HEIC / HEIF: ISO BMFF ....ftyp
  if (
    head.byteLength >= 12 &&
    head[4] === 0x66 && head[5] === 0x74 && head[6] === 0x79 && head[7] === 0x70
  ) {
    return true;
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

/** 增量流式计算整文件 SHA-256（固定 ~192 KiB 内存，支持 AbortSignal 及时取消，P1-12） */
export async function hashSourceStreaming(
  source: Blob | Uint8Array,
  chunkSize = FILE_CHUNK_SIZE,
  signal?: AbortSignal,
): Promise<string> {
  const hasher = sha256.create();
  const total = sourceByteLength(source);
  for (let offset = 0; offset < total; offset += chunkSize) {
    if (signal?.aborted) throw new Error("已取消文件哈希计算");
    const slice = await readSliceBytes(source, offset, chunkSize);
    if (signal?.aborted) throw new Error("已取消文件哈希计算");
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
    const storageId =
      typeof parsed.storageId === "string" && isValidFileId(parsed.storageId)
        ? parsed.storageId
        : undefined;
    const deliveryKind =
      parsed.deliveryKind === "native" || parsed.deliveryKind === "fsa" || parsed.deliveryKind === "blob-download"
        ? parsed.deliveryKind
        : undefined;
    return {
      fileId: parsed.fileId,
      ...(storageId ? { storageId } : {}),
      name: sanitizeFileName(parsed.name),
      mime: typeof parsed.mime === "string" && parsed.mime ? parsed.mime : "application/octet-stream",
      size: Math.max(0, parsed.size),
      sha256: parsed.sha256.toLowerCase(),
      totalChunks: Math.max(1, Math.floor(parsed.totalChunks)),
      ...(typeof parsed.caption === "string" && parsed.caption.trim() ? { caption: parsed.caption.trim() } : {}),
      ...(deliveryKind ? { deliveryKind } : {}),
    };
  } catch {
    return null;
  }
}

/** 识别任意文件协议控制帧（用于拦截未验签来源，禁止把 fileKeyB64 等敏感字段写入普通消息或 UnknownView，P1-09） */
export function looksLikeFileControlPayload(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{")) return false;
  if (!trimmed.includes('"pigeon-file-manifest"') && !trimmed.includes('"pigeon-file-chunk"')) {
    return false;
  }
  try {
    const obj = JSON.parse(trimmed) as { kind?: unknown };
    return obj?.kind === "pigeon-file-manifest" || obj?.kind === "pigeon-file-chunk";
  } catch {
    return false;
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
        !Number.isInteger(obj.chunkSize) ||
        obj.chunkSize < 1024 ||
        obj.chunkSize > 4 * 1024 * 1024 ||
        typeof obj.totalChunks !== "number" ||
        !Number.isInteger(obj.totalChunks) ||
        obj.totalChunks < 1 ||
        obj.totalChunks > MAX_FILE_CHUNKS ||
        typeof obj.sha256 !== "string" ||
        !/^[0-9a-f]{64}$/i.test(obj.sha256) ||
        typeof obj.fileKeyB64 !== "string"
      ) {
        return null;
      }
      // P1-10: 交叉验证 size、chunkSize 与 totalChunks 数学一致性
      if (totalChunksForSize(obj.size, obj.chunkSize) !== obj.totalChunks) {
        return null;
      }
      const keyBytes = unb64(obj.fileKeyB64);
      if (keyBytes.byteLength !== 32) return null;
      return {
        kind: "pigeon-file-manifest",
        v: 1,
        fileId: obj.fileId,
        name: sanitizeFileName(obj.name),
        mime: typeof obj.mime === "string" && parsedMimeSafe(obj.mime) ? obj.mime : "application/octet-stream",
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
        obj.totalChunks > MAX_FILE_CHUNKS ||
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

function parsedMimeSafe(mime: string): boolean {
  return mime.length <= 128 && !/[\r\n\u0000]/.test(mime);
}

// ---------- 离线密文容器：新版流式 NDJSON（PF1）+ 兼容旧版单对象 JSON ----------

export function formatOfflineStreamHeader(manifestBlocks: string[]): string {
  return JSON.stringify({ kind: "pigeon-offline-stream", v: 1, manifestBlocks }) + "\n";
}

export function formatOfflineStreamChunk(chunk: OfflineEncryptedChunk): string {
  return JSON.stringify({ idx: chunk.idx, nonceB64: chunk.nonceB64, ctB64: chunk.ctB64 }) + "\n";
}

export function buildOfflineCipherFile(
  manifestBlocks: string[],
  chunks: OfflineEncryptedChunk[],
): string {
  const lines = [formatOfflineStreamHeader(manifestBlocks)];
  for (const c of chunks) lines.push(formatOfflineStreamChunk(c));
  return lines.join("");
}

function validateChunkEntry(c: unknown): OfflineEncryptedChunk {
  const obj = c as Partial<OfflineEncryptedChunk>;
  if (
    !obj ||
    typeof obj.idx !== "number" ||
    !Number.isInteger(obj.idx) ||
    obj.idx < 0 ||
    obj.idx >= MAX_FILE_CHUNKS ||
    typeof obj.nonceB64 !== "string" ||
    typeof obj.ctB64 !== "string"
  ) {
    throw new Error("加密文件包含损坏的分片记录");
  }
  return { idx: obj.idx, nonceB64: obj.nonceB64, ctB64: obj.ctB64 };
}

export function parseOfflineCipherFile(raw: string): OfflineEncryptedFileEnvelope {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("加密文件内容为空");

  // 检测新版流式 NDJSON（第一行含 pigeon-offline-stream）
  const firstNl = trimmed.indexOf("\n");
  if (firstNl > 0) {
    try {
      const hdr = JSON.parse(trimmed.slice(0, firstNl)) as {
        kind?: string;
        v?: number;
        manifestBlocks?: unknown;
      };
      if (hdr?.kind === "pigeon-offline-stream" && hdr.v === 1 && Array.isArray(hdr.manifestBlocks) && hdr.manifestBlocks.length > 0) {
        const chunks: OfflineEncryptedChunk[] = [];
        const rest = trimmed.slice(firstNl + 1).split("\n");
        for (const line of rest) {
          const s = line.trim();
          if (!s) continue;
          chunks.push(validateChunkEntry(JSON.parse(s)));
        }
        if (chunks.length === 0) throw new Error("加密文件缺少密文分片");
        return {
          kind: "pigeon-offline-file",
          v: 1,
          manifestBlocks: hdr.manifestBlocks as string[],
          chunks,
        };
      }
    } catch (e) {
      if (e instanceof Error && (e.message.includes("损坏") || e.message.includes("缺少"))) throw e;
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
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
  const chunks = obj.chunks.map(validateChunkEntry);
  return {
    kind: "pigeon-offline-file",
    v: 1,
    manifestBlocks: obj.manifestBlocks,
    chunks,
  };
}

/**
 * 流式解析离线 .pigeon-file（恒定内存，支持大文件 NDJSON 流式解析，同时兼容 ≤32 MiB 的旧版单 JSON 文件，P0-09）
 */
export async function streamParseOfflineCipherFile(
  source: Blob | string,
  handlers: {
    onHeader: (manifestBlocks: string[]) => Promise<void>;
    onChunk: (chunk: OfflineEncryptedChunk) => Promise<void>;
  },
  signal?: AbortSignal,
): Promise<{ chunkCount: number }> {
  if (typeof source === "string") {
    const env = parseOfflineCipherFile(source);
    await handlers.onHeader(env.manifestBlocks);
    for (const c of env.chunks) {
      if (signal?.aborted) throw new Error("已取消导入");
      await handlers.onChunk(c);
    }
    return { chunkCount: env.chunks.length };
  }

  // 探测文件头部判断是否为新版 NDJSON 流式格式
  const probeBytes = await readSliceBytes(source, 0, Math.min(source.size, 2048));
  const probeText = new TextDecoder().decode(probeBytes).trimStart();
  const isStreamNdjson = probeText.includes('"pigeon-offline-stream"');

  if (!isStreamNdjson) {
    if (source.size > MAX_LEGACY_OFFLINE_JSON_BYTES) {
      throw new Error("旧版整包 JSON 格式离线文件超过 32 MiB 内存上限，请使用新版密鸽重新导出流式 .pigeon-file");
    }
    const raw = await source.text();
    const env = parseOfflineCipherFile(raw);
    await handlers.onHeader(env.manifestBlocks);
    for (const c of env.chunks) {
      if (signal?.aborted) throw new Error("已取消导入");
      await handlers.onChunk(c);
    }
    return { chunkCount: env.chunks.length };
  }

  // 流式按 256 KiB 分片逐行解析 NDJSON（恒定内存）
  const decoder = new TextDecoder("utf-8");
  const sliceLen = 256 * 1024;
  let offset = 0;
  let carry = "";
  let gotHeader = false;
  let chunkCount = 0;

  const processLine = async (rawLine: string) => {
    const line = rawLine.trim();
    if (!line) return;
    if (signal?.aborted) throw new Error("已取消导入");
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(line) as Record<string, unknown>;
    } catch {
      throw new Error("离线加密文件流包含损坏的 JSON 行");
    }
    if (!gotHeader) {
      if (
        obj.kind !== "pigeon-offline-stream" ||
        obj.v !== 1 ||
        !Array.isArray(obj.manifestBlocks) ||
        obj.manifestBlocks.length === 0
      ) {
        throw new Error("离线加密文件头部格式无效");
      }
      gotHeader = true;
      await handlers.onHeader(obj.manifestBlocks as string[]);
      return;
    }
    const chunk = validateChunkEntry(obj);
    await handlers.onChunk(chunk);
    chunkCount += 1;
  };

  while (offset < source.size) {
    if (signal?.aborted) throw new Error("已取消导入");
    const bytes = await readSliceBytes(source, offset, sliceLen);
    offset += bytes.byteLength;
    carry += decoder.decode(bytes, { stream: offset < source.size });
    let nlIdx = carry.indexOf("\n");
    while (nlIdx !== -1) {
      const line = carry.slice(0, nlIdx);
      carry = carry.slice(nlIdx + 1);
      await processLine(line);
      nlIdx = carry.indexOf("\n");
    }
    if (carry.length > 4 * 1024 * 1024) {
      throw new Error("离线加密文件单行记录异常过大（超过 4 MiB）");
    }
  }
  if (carry.trim()) {
    await processLine(carry);
  }
  if (!gotHeader || chunkCount === 0) {
    throw new Error("离线加密文件不完整或缺少密文分片");
  }
  return { chunkCount };
}
