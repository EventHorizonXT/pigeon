// 客户端发图本地智能压缩（仅针对常规位图 JPEG / PNG / WebP / BMP；自动跳过 GIF 动图、SVG 与小图，
// 且若压缩后体积未显著变小或环境不支持 Canvas 则无损回退原图，绝不外泄任何像素到服务端）。

export interface ImageCompressOptions {
  enabled: boolean;
  /** 长边最大像素，默认 1920 */
  maxDimension?: number;
  /** 编码质量（0.1–1.0），默认 0.82 */
  quality?: number;
  /** 低于该体积的图片跳过压缩，默认 150 KiB */
  minBytesToCompress?: number;
  /** 可选注入解码/编码钩子（便于测试环境确定性覆盖） */
  encodeImpl?: (file: File, maxDimension: number, quality: number) => Promise<{ blob: Blob; mime: string } | null>;
}

export interface ImageCompressResult {
  file: File;
  compressed: boolean;
  originalSize: number;
  compressedSize: number;
}

const COMPRESSIBLE_MIMES = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/bmp"]);
const DEFAULT_MAX_DIMENSION = 1920;
const DEFAULT_QUALITY = 0.82;
const DEFAULT_MIN_BYTES = 150 * 1024;

export function isCompressibleRasterImage(file: Pick<File, "type" | "name">): boolean {
  const mime = (file.type || "").toLowerCase().trim();
  if (mime === "image/gif" || mime === "image/svg+xml") return false;
  if (COMPRESSIBLE_MIMES.has(mime)) return true;
  const lower = file.name.toLowerCase();
  if (lower.endsWith(".gif") || lower.endsWith(".svg")) return false;
  return /\.(jpe?g|png|webp|bmp)$/i.test(lower);
}

function replaceExtForMime(name: string, mime: string): string {
  const ext = mime === "image/webp" ? ".webp" : mime === "image/jpeg" ? ".jpg" : "";
  if (!ext) return name;
  const dot = name.lastIndexOf(".");
  if (dot > 0) {
    return `${name.slice(0, dot)}${ext}`;
  }
  return `${name}${ext}`;
}

const MAX_PNG_CHUNK_HOPS = 512;

type PngAnimProbeResult = "animated" | "static" | "truncated";

function isPngSignature(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
  );
}

function probePngHeaderAnimation(header: Uint8Array): PngAnimProbeResult {
  let off = 8;
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  while (off + 12 <= header.byteLength) {
    const chunkLen = view.getUint32(off, false);
    const tag =
      String.fromCharCode(header[off + 4], header[off + 5], header[off + 6], header[off + 7]);
    if (tag === "acTL") return "animated";
    if (tag === "IDAT") return "static";
    const next = off + 12 + chunkLen;
    if (next <= off || next > header.byteLength) return "truncated";
    off = next;
  }
  return "truncated";
}

/**
 * 检查容器头以识别并跳过动态 WebP（VP8X 动画位 / ANIM 块）与动态 PNG（APNG 的 acTL 块）。
 * 若传入截断头部（`isTruncated = true`）且未能到达 IDAT / 图像帧块，则按保守策略视为可能含动画以保留原图。
 */
export function isAnimatedWebpOrApngBytes(header: Uint8Array, isTruncated = false): boolean {
  // WebP: "RIFF" <4B size> "WEBP" ...
  if (
    header.byteLength >= 16 &&
    header[0] === 0x52 && header[1] === 0x49 && header[2] === 0x46 && header[3] === 0x46 &&
    header[8] === 0x57 && header[9] === 0x45 && header[10] === 0x42 && header[11] === 0x50
  ) {
    let off = 12;
    const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
    while (off + 8 <= header.byteLength) {
      const tag =
        String.fromCharCode(header[off], header[off + 1], header[off + 2], header[off + 3]);
      const chunkLen = view.getUint32(off + 4, true);
      if (tag === "ANIM") return true;
      if (tag === "VP8X" && chunkLen >= 1 && off + 9 <= header.byteLength) {
        if ((header[off + 8] & 0x02) !== 0) return true;
        return false;
      }
      if (tag === "VP8 " || tag === "VP8L") return false;
      const next = off + 8 + chunkLen + (chunkLen & 1);
      if (next <= off || next > header.byteLength) return isTruncated;
      off = next;
    }
    return isTruncated;
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A -> scan chunks until IDAT; acTL before IDAT means APNG
  if (isPngSignature(header)) {
    const res = probePngHeaderAnimation(header);
    if (res === "animated") return true;
    if (res === "static") return false;
    return isTruncated;
  }
  return false;
}

/** 仅按块头 8 字节跳转，跨越超大 ICC/iTXt/XMP 元数据块探测至 IDAT；若结构异常或未见 IDAT 则保守返回 true 保留原图 */
async function probeFullPngForApng(file: File): Promise<boolean> {
  let off = 8;
  const totalSize = file.size;
  for (let hop = 0; hop < MAX_PNG_CHUNK_HOPS; hop += 1) {
    if (off + 12 > totalSize) return true;
    const headSlice = file.slice(off, off + 8);
    if (typeof headSlice.arrayBuffer !== "function") return true;
    const ab = await headSlice.arrayBuffer();
    if (ab.byteLength < 8) return true;
    const head = new Uint8Array(ab);
    const view = new DataView(ab);
    const chunkLen = view.getUint32(0, false);
    const tag = String.fromCharCode(head[4], head[5], head[6], head[7]);
    if (tag === "acTL") return true;
    if (tag === "IDAT") return false;
    const next = off + 12 + chunkLen;
    if (!Number.isSafeInteger(next) || next <= off || next > totalSize) return true;
    off = next;
  }
  return true;
}

async function isAnimatedRasterFile(file: File): Promise<boolean> {
  const mime = (file.type || "").toLowerCase().trim();
  const lower = file.name.toLowerCase();
  const maybeWebpOrPng =
    mime === "image/webp" || mime === "image/png" || lower.endsWith(".webp") || lower.endsWith(".png");
  if (!maybeWebpOrPng || typeof file.slice !== "function") return false;
  try {
    const slice = file.slice(0, 262_144);
    const ab = typeof slice.arrayBuffer === "function" ? await slice.arrayBuffer() : null;
    if (!ab) return false;
    const bytes = new Uint8Array(ab);
    const truncated = file.size > bytes.byteLength;
    if (isPngSignature(bytes)) {
      const res = probePngHeaderAnimation(bytes);
      if (res === "animated") return true;
      if (res === "static") return false;
      if (truncated) {
        return await probeFullPngForApng(file);
      }
      return false;
    }
    return isAnimatedWebpOrApngBytes(bytes, truncated);
  } catch {
    return true;
  }
}

function canvasHasTransparency(ctx: CanvasRenderingContext2D, w: number, h: number): boolean {
  try {
    const data = ctx.getImageData(0, 0, w, h).data;
    for (let i = 3; i < data.length; i += 4) {
      if (data[i] < 255) return true;
    }
    return false;
  } catch {
    // 无法读取像素时按保守策略视为可能含透明通道，避免 JPEG 黑底损坏
    return true;
  }
}

async function encodeViaBrowserCanvas(
  file: File,
  maxDimension: number,
  quality: number,
): Promise<{ blob: Blob; mime: string } | null> {
  if (typeof document === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
    return null;
  }
  const objectUrl = URL.createObjectURL(file);
  let canvas: HTMLCanvasElement | null = null;
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("image_decode_failed"));
      el.src = objectUrl;
    });
    const srcW = img.naturalWidth || img.width;
    const srcH = img.naturalHeight || img.height;
    if (!srcW || !srcH) return null;

    const scale = Math.min(1, maxDimension / Math.max(srcW, srcH));
    const dstW = Math.max(1, Math.round(srcW * scale));
    const dstH = Math.max(1, Math.round(srcH * scale));

    canvas = document.createElement("canvas");
    canvas.width = dstW;
    canvas.height = dstH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(img, 0, 0, dstW, dstH);

    const toBlob = (mime: string) =>
      new Promise<Blob | null>((resolve) => {
        try {
          canvas!.toBlob((b) => resolve(b), mime, quality);
        } catch {
          resolve(null);
        }
      });

    // 优先 WebP（保留透明通道）
    const webp = await toBlob("image/webp");
    if (webp && webp.type === "image/webp" && webp.size > 0) {
      return { blob: webp, mime: "image/webp" };
    }
    // WebKit / WKWebView 不支持 WebP 编码而回退 JPEG 前，若 PNG/WebP/32-bit BMP 含透明像素则保留原图，防止透明背景变纯黑 #000000
    const srcMime = (file.type || "").toLowerCase().trim();
    const mayHaveAlpha =
      srcMime === "image/png" ||
      srcMime === "image/webp" ||
      srcMime === "image/bmp" ||
      /\.(png|webp|bmp)$/i.test(file.name);
    if (mayHaveAlpha && canvasHasTransparency(ctx, dstW, dstH)) {
      return null;
    }
    const jpeg = await toBlob("image/jpeg");
    if (jpeg && jpeg.type === "image/jpeg" && jpeg.size > 0) {
      return { blob: jpeg, mime: "image/jpeg" };
    }
    return null;
  } catch {
    return null;
  } finally {
    if (canvas) {
      canvas.width = 0;
      canvas.height = 0;
    }
    URL.revokeObjectURL(objectUrl);
  }
}

export async function maybeCompressImageFile(
  file: File,
  opts: ImageCompressOptions,
): Promise<ImageCompressResult> {
  const originalSize = file.size;
  const minBytes = opts.minBytesToCompress ?? DEFAULT_MIN_BYTES;
  if (!opts.enabled || originalSize < minBytes || !isCompressibleRasterImage(file)) {
    return { file, compressed: false, originalSize, compressedSize: originalSize };
  }
  if (await isAnimatedRasterFile(file)) {
    return { file, compressed: false, originalSize, compressedSize: originalSize };
  }
  const maxDim = opts.maxDimension ?? DEFAULT_MAX_DIMENSION;
  const quality = opts.quality ?? DEFAULT_QUALITY;
  const encoderFn = opts.encodeImpl ?? encodeViaBrowserCanvas;

  try {
    const encoded = await encoderFn(file, maxDim, quality);
    if (!encoded || encoded.blob.size === 0) {
      return { file, compressed: false, originalSize, compressedSize: originalSize };
    }
    // 至少节省 8% 体积才替换，避免对已高度压缩的图片白做有损重编码
    if (encoded.blob.size >= Math.floor(originalSize * 0.92)) {
      return { file, compressed: false, originalSize, compressedSize: originalSize };
    }
    const nextName = replaceExtForMime(file.name, encoded.mime);
    const outFile = new File([encoded.blob], nextName, {
      type: encoded.mime,
      lastModified: file.lastModified,
    });
    return {
      file: outFile,
      compressed: true,
      originalSize,
      compressedSize: outFile.size,
    };
  } catch {
    return { file, compressed: false, originalSize, compressedSize: originalSize };
  }
}
