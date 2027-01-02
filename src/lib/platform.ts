// 剪贴板与文件导出：Tauri 原生原子/Android content:// 流式写入，浏览器 File System Access 流式保存与有界 Blob 回退
// 覆盖 P0-09（内存回退硬上限）、NEW-P1-05（导出与预览强校验格式/长度/SHA-256）、P1-13（区分落盘与触发下载）、P2-03（预览预算预扣与像素上限）
import { sha256 } from "@noble/hashes/sha2.js";
import {
  decryptLocalAttachmentChunkDetailed,
  LocalAttachmentIntegrityError,
  streamDecryptLocalAttachment,
  type DecryptChunkOptions,
  type DecryptedChunkMeta,
  type LocalAttachmentFormat,
} from "./localCrypto";
import { isSafeRasterImageBytes } from "./fileTransfer";

function inTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function decodeBase64Bytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

export async function copyText(text: string): Promise<void> {
  if (inTauri()) {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    await writeText(text);
    return;
  }
  await navigator.clipboard.writeText(text);
}

export async function pasteText(): Promise<string | null> {
  if (inTauri()) {
    try {
      const { readText } = await import("@tauri-apps/plugin-clipboard-manager");
      return await readText();
    } catch {
      return null;
    }
  }
  try {
    return await navigator.clipboard.readText();
  } catch {
    return null;
  }
}

/** 弹出保存对话框并原子写入文本文件（兼容 Android content:// URI；用户取消返回 null） */
export async function saveTextFile(defaultName: string, contents: string): Promise<string | null> {
  if (!contents) {
    throw new Error("导出内容为空，已取消保存");
  }
  if (inTauri()) {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const path = await save({ defaultPath: defaultName });
    if (!path) return null;
    const { tauri } = await import("./db");
    await tauri.writeTextFile(path, contents);
    return path;
  }
  const blob = new Blob([contents], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = defaultName;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  return defaultName;
}

/** 在系统默认浏览器中打开外部链接（Tauri 走 opener 插件，Web/PWA 走新标签页） */
export async function openExternalUrl(url: string): Promise<void> {
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error("仅允许打开 http(s) 外部链接");
  }
  if (inTauri()) {
    const { openUrl } = await import("@tauri-apps/plugin-opener");
    await openUrl(trimmed);
    return;
  }
  const link = document.createElement("a");
  link.href = trimmed;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.click();
}

/** 无原生/File System Access 能力时的浏览器内存 Blob 导出硬上限（64 MiB），防止 OOM（P0-09） */
export const MAX_MEMORY_FALLBACK_EXPORT_BYTES = 64 * 1024 * 1024;

export interface StreamingWriter {
  label: string;
  /** 导出落盘方式：native / fsa 保证已同步落盘，blob-download 仅能确认已触发浏览器下载（P1-13） */
  deliveryKind: "native" | "fsa" | "blob-download";
  writeBytes: (chunk: Uint8Array) => Promise<void>;
  writeText: (text: string) => Promise<void>;
  finish: (expectedBytes?: number) => Promise<string>;
  abort: () => Promise<void>;
}

const textEncoder = new TextEncoder();

/**
 * 打开流式导出句柄（恒定内存，支持大文件导出）：
 * - Tauri：走原生原子临时文件 / Android content:// URI 延迟截断流式写入（P0-09, P1-14, P1-30）
 * - 支持 File System Access API 的浏览器：走 showSaveFilePicker WritableStream
 * - 其他浏览器：回退有界 Blob（硬上限 64 MiB，超过即前置拒绝防 OOM，P0-09）
 * 返回 null 表示用户主动取消保存对话框（P1-13）
 */
export async function openStreamingExport(
  defaultName: string,
  mime = "application/octet-stream",
  estimatedBytes?: number,
): Promise<StreamingWriter | null> {
  if (inTauri()) {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const destPath = await save({ defaultPath: defaultName });
    if (!destPath) return null;
    const { tauri } = await import("./db");
    const handleId = await tauri.exportStreamOpen(destPath);
    let closed = false;
    const writeBytes = async (chunk: Uint8Array) => {
      if (closed) throw new Error("导出流已关闭");
      if (chunk.byteLength === 0) return;
      await tauri.exportStreamWrite(handleId, bytesToB64(chunk));
    };
    return {
      label: destPath,
      deliveryKind: "native",
      writeBytes,
      async writeText(text: string) {
        await writeBytes(textEncoder.encode(text));
      },
      async finish(expectedBytes?: number) {
        if (closed) return destPath;
        await tauri.exportStreamFinish(handleId, expectedBytes);
        closed = true;
        return destPath;
      },
      async abort() {
        if (closed) return;
        closed = true;
        await tauri.exportStreamAbort(handleId).catch(() => {});
      },
    };
  }

  // 现代 Chromium 浏览器支持 showSaveFilePicker 真正流式落盘（零整包 Blob 内存占用）
  const picker =
    typeof window !== "undefined"
      ? (window as unknown as {
          showSaveFilePicker?: (opts: { suggestedName: string }) => Promise<{
            name: string;
            createWritable: () => Promise<{
              write: (data: Uint8Array | string) => Promise<void>;
              close: () => Promise<void>;
              abort: () => Promise<void>;
            }>;
          }>;
        }).showSaveFilePicker
      : undefined;

  if (typeof picker === "function") {
    try {
      const handle = await picker({ suggestedName: defaultName });
      const writable = await handle.createWritable();
      let closed = false;
      const writeBytes = async (chunk: Uint8Array) => {
        if (closed) throw new Error("导出流已关闭");
        if (chunk.byteLength === 0) return;
        await writable.write(chunk);
      };
      return {
        label: handle.name || defaultName,
        deliveryKind: "fsa",
        writeBytes,
        async writeText(text: string) {
          await writeBytes(textEncoder.encode(text));
        },
        async finish() {
          if (closed) return handle.name || defaultName;
          await writable.close();
          closed = true;
          return handle.name || defaultName;
        },
        async abort() {
          if (closed) return;
          closed = true;
          await writable.abort().catch(() => {});
        },
      };
    } catch (e) {
      if ((e as DOMException)?.name === "AbortError") {
        return null;
      }
      // 无手势或不支持时优雅回退到有界 Blob 下载
    }
  }

  // P0-09：内存回退前先预检估计大小，拒绝无上限内存累积
  if (typeof estimatedBytes === "number" && estimatedBytes > MAX_MEMORY_FALLBACK_EXPORT_BYTES) {
    throw new Error(
      `当前浏览器不支持磁盘流式写入，内存导出上限为 ${Math.round(MAX_MEMORY_FALLBACK_EXPORT_BYTES / 1024 / 1024)} MiB，请使用桌面客户端或支持文件流式保存的浏览器导出大文件`,
    );
  }

  const parts: BlobPart[] = [];
  let bufferedBytes = 0;
  let closed = false;
  const checkBudget = (delta: number) => {
    bufferedBytes += delta;
    if (bufferedBytes > MAX_MEMORY_FALLBACK_EXPORT_BYTES) {
      closed = true;
      parts.length = 0;
      throw new Error(
        `导出内容超出浏览器内存安全上限（${Math.round(MAX_MEMORY_FALLBACK_EXPORT_BYTES / 1024 / 1024)} MiB），已中止以防崩溃`,
      );
    }
  };
  return {
    label: defaultName,
    deliveryKind: "blob-download",
    async writeBytes(chunk: Uint8Array) {
      if (closed) throw new Error("导出流已关闭");
      if (chunk.byteLength === 0) return;
      checkBudget(chunk.byteLength);
      parts.push(new Uint8Array(chunk) as unknown as BlobPart);
    },
    async writeText(text: string) {
      if (closed) throw new Error("导出流已关闭");
      const encoded = textEncoder.encode(text);
      checkBudget(encoded.byteLength);
      parts.push(encoded as unknown as BlobPart);
    },
    async finish(expectedBytes?: number) {
      if (closed) return defaultName;
      if (expectedBytes !== undefined && bufferedBytes !== expectedBytes) {
        const actualBytes = bufferedBytes;
        closed = true;
        bufferedBytes = 0;
        parts.length = 0;
        throw new Error(`导出字节校验失败：预期 ${expectedBytes} 字节，实际 ${actualBytes} 字节`);
      }
      const blob = new Blob(parts, { type: mime || "application/octet-stream" });
      let url: string | null = null;
      let anchor: HTMLAnchorElement | null = null;
      try {
        url = URL.createObjectURL(blob);
        anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = defaultName;
        anchor.rel = "noopener";
        document.body.appendChild(anchor);
        anchor.click();
        closed = true;
        bufferedBytes = 0;
        parts.length = 0;
      } catch (e) {
        if (url && typeof URL.revokeObjectURL === "function") {
          URL.revokeObjectURL(url);
        }
        throw e;
      } finally {
        if (anchor && anchor.parentNode) {
          anchor.parentNode.removeChild(anchor);
        }
      }
      const revokeUrl = url;
      setTimeout(() => {
        if (revokeUrl && typeof URL.revokeObjectURL === "function") {
          URL.revokeObjectURL(revokeUrl);
        }
      }, 5000);
      return defaultName;
    },
    async abort() {
      closed = true;
      bufferedBytes = 0;
      parts.length = 0;
    },
  };
}

export interface AttachmentVerifyExpectation {
  expectedSize?: number;
  expectedSha256?: string;
}

export interface LocalAttachmentDecryptor {
  decryptChunk: (
    storageId: string,
    chunkIdx: number,
    frameBytes: Uint8Array,
    opts?: DecryptChunkOptions,
  ) => Promise<DecryptedChunkMeta>;
}

export type LocalAttachmentKeyOrDecryptor = Uint8Array | null | LocalAttachmentDecryptor;

function isAttachmentDecryptor(v: LocalAttachmentKeyOrDecryptor): v is LocalAttachmentDecryptor {
  return v !== null && !(v instanceof Uint8Array) && typeof v === "object" && typeof v.decryptChunk === "function";
}

/**
 * 将已校验落盘的本地二进制附件流式解密并导出到用户指定位置：
 * - 按可信元数据确定格式（已加密/已迁移绝不回落明文）
 * - 流式校验明文总长度、帧完整性与整文件 SHA-256，校验通过才原子提交（NEW-P1-05, P1-14, P1-30）
 */
export async function saveBinaryAttachment(
  storageId: string,
  defaultName: string,
  mime = "application/octet-stream",
  localDekOrDecryptor: LocalAttachmentKeyOrDecryptor = null,
  expect?: AttachmentVerifyExpectation,
): Promise<{ path: string; deliveryKind: StreamingWriter["deliveryKind"] } | null> {
  const decryptor = isAttachmentDecryptor(localDekOrDecryptor) ? localDekOrDecryptor : null;
  const localDek: Uint8Array | null = isAttachmentDecryptor(localDekOrDecryptor) ? null : localDekOrDecryptor;
  const { tauri } = await import("./db");
  const info = await tauri.attachmentInfo(storageId);
  if (!info.exists || info.verified === false) {
    throw new Error("本地附件尚未校验完成或已被清理");
  }

  const expectedSize = expect?.expectedSize ?? info.plainSize ?? undefined;
  const expectedSha256 = expect?.expectedSha256 ?? info.sha256 ?? undefined;
  const trustedFormat: LocalAttachmentFormat | undefined =
    info.format ?? (info.legacy ? "plain" : undefined);
  const requireEncrypted = trustedFormat === "pga2" || trustedFormat === "pga1";

  const writer = await openStreamingExport(defaultName, mime, expectedSize ?? info.size);
  if (!writer) return null;

  try {
    if (!inTauri() && typeof indexedDB !== "undefined") {
      const { iterateWebAttachmentChunks } = await import("./webDb");
      let totalPlain = 0;
      let seenFinal = false;
      let seenPga2 = false;
      let chunkCount = 0;
      const hasher = expectedSha256 ? sha256.create() : null;
      const ok = await iterateWebAttachmentChunks(storageId, async (stored, idx, totalChunks, meta) => {
        const mustEnc =
          requireEncrypted || meta.format === "pga2" || meta.format === "pga1";
        const detail = decryptor
          ? await decryptor.decryptChunk(storageId, idx, stored, {
              requireEncrypted: mustEnc,
              expectedTotalChunks: totalChunks,
            })
          : decryptLocalAttachmentChunkDetailed(localDek, storageId, idx, stored, {
              requireEncrypted: mustEnc,
              expectedTotalChunks: totalChunks,
            });
        if (detail.format === "pga2") {
          seenPga2 = true;
          if (detail.isFinal) seenFinal = true;
        }
        if (hasher) hasher.update(detail.plain);
        totalPlain += detail.plain.byteLength;
        chunkCount += 1;
        await writer.writeBytes(detail.plain);
      });
      if (!ok) throw new Error("本地附件不存在或已被清理");
      if (seenPga2 && !seenFinal && (info.totalChunks ?? 0) > 0) {
        throw new LocalAttachmentIntegrityError("本地加密附件缺少末帧标记，可能已被截断");
      }
      if (info.totalChunks != null && chunkCount !== info.totalChunks) {
        throw new LocalAttachmentIntegrityError(`本地附件分片数不完整：预期 ${info.totalChunks}，实际 ${chunkCount}`);
      }
      if (expectedSize !== undefined && totalPlain !== expectedSize) {
        throw new LocalAttachmentIntegrityError(`本地附件长度不符：预期 ${expectedSize} 字节，实际 ${totalPlain} 字节`);
      }
      if (hasher && expectedSha256) {
        const actualHex = bytesToHex(hasher.digest());
        if (actualHex !== expectedSha256.toLowerCase()) {
          throw new LocalAttachmentIntegrityError("本地附件 SHA-256 完整性校验失败");
        }
      }
      const savedPath = await writer.finish(expectedSize ?? totalPlain);
      return { path: savedPath, deliveryKind: writer.deliveryKind };
    }

    const totalPlain = await streamDecryptLocalAttachment(
      storageId,
      localDek,
      async (offset, length) => {
        const res = await tauri.attachmentReadChunk(storageId, offset, length);
        return {
          bytes: decodeBase64Bytes(res.dataB64),
          totalSize: res.totalSize,
          eof: res.eof,
        };
      },
      async (plain) => {
        await writer.writeBytes(plain);
      },
      {
        format: trustedFormat,
        requireEncrypted,
        expectedPlainSize: expectedSize,
        expectedSha256,
        expectedTotalChunks: info.totalChunks ?? undefined,
        decryptFrame: decryptor ? decryptor.decryptChunk : undefined,
      },
    );
    const savedPath = await writer.finish(expectedSize ?? totalPlain);
    return { path: savedPath, deliveryKind: writer.deliveryKind };
  } catch (err) {
    await writer.abort();
    throw err;
  }
}

// 图片预览全局内存与像素预算控制（P2-03）：并发预扣预算、失败释放、校验位图尺寸上限防解码炸弹
const MAX_TOTAL_PREVIEW_BYTES = 48 * 1024 * 1024;
const MAX_PREVIEW_PIXELS = 25_000_000; // 25 MP（如 5000x5000）
const MAX_PREVIEW_EDGE = 8192;
const activePreviewSizes = new Map<string, number>();
let activePreviewTotalBytes = 0;
let reservedPreviewBytes = 0;

export function revokeTrackedPreviewUrl(url: string | null | undefined): void {
  if (!url) return;
  const sz = activePreviewSizes.get(url);
  if (sz !== undefined) {
    activePreviewSizes.delete(url);
    activePreviewTotalBytes = Math.max(0, activePreviewTotalBytes - sz);
  }
  URL.revokeObjectURL(url);
}

/** 快速从 PNG/JPEG/GIF/WEBP/BMP/ICO 头部解析像素尺寸，防止小体积图片炸弹耗尽解码内存（P2-03） */
export function inspectRasterDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 10) return null;
  // BMP: "BM" + 14B file header + DIB header (>=12B)
  if (bytes[0] === 0x42 && bytes[1] === 0x4d && bytes.length >= 26) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const dibSize = view.getUint32(14, true);
    if (dibSize === 12) {
      return { width: view.getUint16(18, true), height: view.getUint16(20, true) };
    }
    if (dibSize >= 40) {
      return { width: Math.abs(view.getInt32(18, true)), height: Math.abs(view.getInt32(22, true)) };
    }
    return null;
  }
  // ICO: 00 00 01 00 + count + entries (16B each; 0 means 256)
  if (bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0x01 && bytes[3] === 0x00 && bytes.length >= 22) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const count = Math.min(view.getUint16(4, true), Math.floor((bytes.length - 6) / 16));
    let maxW = 0;
    let maxH = 0;
    for (let i = 0; i < count; i++) {
      const off = 6 + i * 16;
      const w = bytes[off] === 0 ? 256 : bytes[off];
      const h = bytes[off + 1] === 0 ? 256 : bytes[off + 1];
      if (w * h > maxW * maxH) {
        maxW = w;
        maxH = h;
      }
    }
    return maxW > 0 && maxH > 0 ? { width: maxW, height: maxH } : null;
  }
  if (bytes.length < 24) return null;
  // PNG: 8B sig + 4B len + "IHDR" + 4B width + 4B height
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) };
  }
  // GIF87a / GIF89a
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return { width: view.getUint16(6, true), height: view.getUint16(8, true) };
  }
  // WebP: RIFF....WEBP
  if (
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50 &&
    bytes.length >= 30
  ) {
    const tag = String.fromCharCode(bytes[12], bytes[13], bytes[14], bytes[15]);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (tag === "VP8X") {
      const w = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const h = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      return { width: w, height: h };
    }
    if (tag === "VP8 " && bytes.length >= 30) {
      return { width: view.getUint16(26, true) & 0x3fff, height: view.getUint16(28, true) & 0x3fff };
    }
    if (tag === "VP8L" && bytes.length >= 25) {
      const b0 = bytes[21], b1 = bytes[22], b2 = bytes[23], b3 = bytes[24];
      const w = 1 + (((b1 & 0x3f) << 8) | b0);
      const h = 1 + (((b3 & 0x0f) << 10) | (b2 << 2) | ((b1 & 0xc0) >> 6));
      return { width: w, height: h };
    }
  }
  // JPEG: 扫描 SOF0/SOF1/SOF2 标记
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let i = 2;
    while (i + 9 < bytes.length) {
      if (bytes[i] !== 0xff) break;
      const marker = bytes[i + 1];
      if (marker === 0xd9 || marker === 0xda) break;
      const segLen = (bytes[i + 2] << 8) | bytes[i + 3];
      if (segLen < 2 || i + 2 + segLen > bytes.length) break;
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        const h = (bytes[i + 5] << 8) | bytes[i + 6];
        const w = (bytes[i + 7] << 8) | bytes[i + 8];
        return { width: w, height: h };
      }
      i += 2 + segLen;
    }
  }
  return null;
}

/** 读取本地已校验位图附件生成临时 Blob URL（同步预扣预算、自动解密强校验、检查位图魔数与像素面积，P2-03, NEW-P1-05） */
export async function loadAttachmentBlobUrl(
  storageId: string,
  mime = "application/octet-stream",
  maxPreviewBytes = 12 * 1024 * 1024,
  localDekOrDecryptor: LocalAttachmentKeyOrDecryptor = null,
  expect?: AttachmentVerifyExpectation,
): Promise<string | null> {
  const decryptor = isAttachmentDecryptor(localDekOrDecryptor) ? localDekOrDecryptor : null;
  const localDek: Uint8Array | null = isAttachmentDecryptor(localDekOrDecryptor) ? null : localDekOrDecryptor;
  const { tauri } = await import("./db");
  const info = await tauri.attachmentInfo(storageId);
  if (!info.exists || info.verified === false || info.size === 0 || info.size > maxPreviewBytes) return null;

  const estimatedBytes = expect?.expectedSize ?? info.plainSize ?? info.size;
  if (estimatedBytes <= 0 || estimatedBytes > maxPreviewBytes) return null;
  // P2-03：在异步读取前同步预留预算，避免并发解码超支
  if (activePreviewTotalBytes + reservedPreviewBytes + estimatedBytes > MAX_TOTAL_PREVIEW_BYTES) {
    return null;
  }
  reservedPreviewBytes += estimatedBytes;

  const expectedSize = expect?.expectedSize ?? info.plainSize ?? undefined;
  const expectedSha256 = expect?.expectedSha256 ?? info.sha256 ?? undefined;
  const trustedFormat: LocalAttachmentFormat | undefined =
    info.format ?? (info.legacy ? "plain" : undefined);
  const requireEncrypted = trustedFormat === "pga2" || trustedFormat === "pga1";

  const parts: BlobPart[] = [];
  let headChecked = false;
  let totalPlain = 0;

  const pushPlain = (plain: Uint8Array) => {
    if (!headChecked && plain.byteLength > 0) {
      headChecked = true;
      if (!isSafeRasterImageBytes(plain)) {
        throw new Error("非安全位图格式，已跳过内联预览");
      }
      const dims = inspectRasterDimensions(plain);
      // P2-03: 无法可靠探测像素尺寸的位图同样拒绝内联预览（fail-closed，防止未知格式或截断头绕过像素上限）
      if (
        !dims ||
        dims.width <= 0 ||
        dims.height <= 0 ||
        dims.width > MAX_PREVIEW_EDGE ||
        dims.height > MAX_PREVIEW_EDGE ||
        dims.width * dims.height > MAX_PREVIEW_PIXELS
      ) {
        throw new Error("图片像素尺寸无法识别或超出安全预览上限");
      }
    }
    totalPlain += plain.byteLength;
    if (totalPlain > maxPreviewBytes) {
      throw new Error("预览图片体积超出单图上限");
    }
    parts.push(new Uint8Array(plain) as unknown as BlobPart);
  };

  try {
    if (!inTauri() && typeof indexedDB !== "undefined") {
      const { iterateWebAttachmentChunks } = await import("./webDb");
      const hasher = expectedSha256 ? sha256.create() : null;
      let seenPga2 = false;
      let seenFinal = false;
      const ok = await iterateWebAttachmentChunks(storageId, async (stored, idx, totalChunks, meta) => {
        const mustEnc =
          requireEncrypted || meta.format === "pga2" || meta.format === "pga1";
        const detail = decryptor
          ? await decryptor.decryptChunk(storageId, idx, stored, {
              requireEncrypted: mustEnc,
              expectedTotalChunks: totalChunks,
            })
          : decryptLocalAttachmentChunkDetailed(localDek, storageId, idx, stored, {
              requireEncrypted: mustEnc,
              expectedTotalChunks: totalChunks,
            });
        if (detail.format === "pga2") {
          seenPga2 = true;
          if (detail.isFinal) seenFinal = true;
        }
        if (hasher) hasher.update(detail.plain);
        pushPlain(detail.plain);
      });
      if (!ok || totalPlain === 0) return null;
      if (seenPga2 && !seenFinal && (info.totalChunks ?? 0) > 0) return null;
      if (expectedSize !== undefined && totalPlain !== expectedSize) return null;
      if (hasher && expectedSha256 && bytesToHex(hasher.digest()) !== expectedSha256.toLowerCase()) {
        return null;
      }
    } else {
      await streamDecryptLocalAttachment(
        storageId,
        localDek,
        async (offset, length) => {
          const res = await tauri.attachmentReadChunk(storageId, offset, length);
          return {
            bytes: decodeBase64Bytes(res.dataB64),
            totalSize: res.totalSize,
            eof: res.eof,
          };
        },
        (plain) => pushPlain(plain),
        {
          format: trustedFormat,
          requireEncrypted,
          expectedPlainSize: expectedSize,
          expectedSha256,
          expectedTotalChunks: info.totalChunks ?? undefined,
          decryptFrame: decryptor ? decryptor.decryptChunk : undefined,
        },
      );
      if (totalPlain === 0) return null;
    }

    const url = URL.createObjectURL(new Blob(parts, { type: mime }));
    activePreviewSizes.set(url, totalPlain);
    activePreviewTotalBytes += totalPlain;
    return url;
  } catch {
    return null;
  } finally {
    reservedPreviewBytes = Math.max(0, reservedPreviewBytes - estimatedBytes);
  }
}

/** 导出二进制或离线密文文件（如 .pigeon-file；取消返回 null） */
export async function saveBinaryBlob(
  defaultName: string,
  contents: Blob | Uint8Array | string,
  mime = "application/octet-stream",
): Promise<string | null> {
  if (typeof contents === "string") {
    return saveTextFile(defaultName, contents);
  }
  const est = contents instanceof Uint8Array ? contents.byteLength : contents.size;
  const writer = await openStreamingExport(defaultName, mime, est);
  if (!writer) return null;
  try {
    if (contents instanceof Uint8Array) {
      await writer.writeBytes(contents);
      return await writer.finish(contents.byteLength);
    }
    const sliceLen = 256 * 1024;
    let offset = 0;
    while (offset < contents.size) {
      const buf = new Uint8Array(await contents.slice(offset, offset + sliceLen).arrayBuffer());
      await writer.writeBytes(buf);
      offset += buf.byteLength;
    }
    return await writer.finish(contents.size);
  } catch (err) {
    await writer.abort();
    throw err;
  }
}
