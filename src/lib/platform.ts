// 剪贴板与文件导出：Tauri 环境用原生流式写入（兼容 Android content:// URI 与原子落盘），浏览器支持 File System Access 流式保存与降级下载
import {
  decryptLocalAttachmentChunk,
  streamDecryptLocalAttachment,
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

export interface StreamingWriter {
  label: string;
  writeBytes: (chunk: Uint8Array) => Promise<void>;
  writeText: (text: string) => Promise<void>;
  finish: (expectedBytes?: number) => Promise<string>;
  abort: () => Promise<void>;
}

const textEncoder = new TextEncoder();

/**
 * 打开流式导出句柄（恒定内存，支持大文件导出）：
 * - Tauri：走原生原子临时文件 / Android content:// URI 流式写入（P0-09, P1-14, P1-30）
 * - 支持 File System Access API 的浏览器：走 showSaveFilePicker WritableStream
 * - 其他浏览器：回退分段 Blob 触发下载
 * 返回 null 表示用户主动取消保存对话框（P1-13）
 */
export async function openStreamingExport(
  defaultName: string,
  mime = "application/octet-stream",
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
      writeBytes,
      async writeText(text: string) {
        await writeBytes(textEncoder.encode(text));
      },
      async finish(expectedBytes?: number) {
        if (closed) return destPath;
        closed = true;
        await tauri.exportStreamFinish(handleId, expectedBytes);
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
        writeBytes,
        async writeText(text: string) {
          await writeBytes(textEncoder.encode(text));
        },
        async finish() {
          if (closed) return handle.name || defaultName;
          closed = true;
          await writable.close();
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
      // 无手势或不支持时优雅回退到 Blob 触发下载
    }
  }

  const parts: BlobPart[] = [];
  let closed = false;
  return {
    label: defaultName,
    async writeBytes(chunk: Uint8Array) {
      if (closed) throw new Error("导出流已关闭");
      if (chunk.byteLength === 0) return;
      parts.push(new Uint8Array(chunk) as unknown as BlobPart);
    },
    async writeText(text: string) {
      if (closed) throw new Error("导出流已关闭");
      parts.push(text);
    },
    async finish() {
      if (closed) return defaultName;
      closed = true;
      const blob = new Blob(parts, { type: mime || "application/octet-stream" });
      parts.length = 0;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = defaultName;
      a.rel = "noopener";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      return defaultName;
    },
    async abort() {
      closed = true;
      parts.length = 0;
    },
  };
}

/**
 * 将已校验落盘的本地二进制附件流式解密并导出到用户指定位置（大文件恒定内存，支持静态加密解密与 Android content:// URI）
 */
export async function saveBinaryAttachment(
  storageId: string,
  defaultName: string,
  mime = "application/octet-stream",
  localDek: Uint8Array | null = null,
): Promise<string | null> {
  const { tauri } = await import("./db");
  const info = await tauri.attachmentInfo(storageId);
  if (!info.exists || info.verified === false) {
    throw new Error("本地附件尚未校验完成或已被清理");
  }

  const writer = await openStreamingExport(defaultName, mime);
  if (!writer) return null;

  try {
    if (!inTauri() && typeof indexedDB !== "undefined") {
      const { iterateWebAttachmentChunks } = await import("./webDb");
      let totalPlain = 0;
      const ok = await iterateWebAttachmentChunks(storageId, async (stored, idx) => {
        const plain = decryptLocalAttachmentChunk(localDek, storageId, idx, stored);
        totalPlain += plain.byteLength;
        await writer.writeBytes(plain);
      });
      if (!ok) throw new Error("本地附件不存在或已被清理");
      return await writer.finish(totalPlain);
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
    );
    return await writer.finish(totalPlain);
  } catch (err) {
    await writer.abort();
    throw err;
  }
}

// 图片预览全局内存预算控制（P2-03）：避免多张原图同时解码撑爆内存
const MAX_TOTAL_PREVIEW_BYTES = 48 * 1024 * 1024;
const activePreviewSizes = new Map<string, number>();
let activePreviewTotalBytes = 0;

export function revokeTrackedPreviewUrl(url: string | null | undefined): void {
  if (!url) return;
  const sz = activePreviewSizes.get(url);
  if (sz !== undefined) {
    activePreviewSizes.delete(url);
    activePreviewTotalBytes = Math.max(0, activePreviewTotalBytes - sz);
  }
  URL.revokeObjectURL(url);
}

/** 读取本地已校验位图附件生成临时 Blob URL（自动解密静态加密、校验图片魔数并遵守总内存预算，P2-03） */
export async function loadAttachmentBlobUrl(
  storageId: string,
  mime = "application/octet-stream",
  maxPreviewBytes = 12 * 1024 * 1024,
  localDek: Uint8Array | null = null,
): Promise<string | null> {
  const { tauri } = await import("./db");
  const info = await tauri.attachmentInfo(storageId);
  if (!info.exists || info.verified === false || info.size === 0 || info.size > maxPreviewBytes) return null;
  if (activePreviewTotalBytes + info.size > MAX_TOTAL_PREVIEW_BYTES) return null;

  const parts: BlobPart[] = [];
  let headChecked = false;
  let totalPlain = 0;

  const pushPlain = (plain: Uint8Array) => {
    if (!headChecked && plain.byteLength > 0) {
      headChecked = true;
      if (!isSafeRasterImageBytes(plain)) {
        throw new Error("非安全位图格式，已跳过内联预览");
      }
    }
    totalPlain += plain.byteLength;
    parts.push(new Uint8Array(plain) as unknown as BlobPart);
  };

  try {
    if (!inTauri() && typeof indexedDB !== "undefined") {
      const { iterateWebAttachmentChunks } = await import("./webDb");
      const ok = await iterateWebAttachmentChunks(storageId, async (stored, idx) => {
        pushPlain(decryptLocalAttachmentChunk(localDek, storageId, idx, stored));
      });
      if (!ok || totalPlain === 0) return null;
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
      );
      if (totalPlain === 0) return null;
    }
  } catch {
    return null;
  }

  const url = URL.createObjectURL(new Blob(parts, { type: mime }));
  activePreviewSizes.set(url, totalPlain);
  activePreviewTotalBytes += totalPlain;
  return url;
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
  const writer = await openStreamingExport(defaultName, mime);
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
