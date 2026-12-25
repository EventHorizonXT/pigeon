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

async function encodeViaBrowserCanvas(
  file: File,
  maxDimension: number,
  quality: number,
): Promise<{ blob: Blob; mime: string } | null> {
  if (typeof document === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
    return null;
  }
  const objectUrl = URL.createObjectURL(file);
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

    const canvas = document.createElement("canvas");
    canvas.width = dstW;
    canvas.height = dstH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.drawImage(img, 0, 0, dstW, dstH);

    const toBlob = (mime: string) =>
      new Promise<Blob | null>((resolve) => {
        try {
          canvas.toBlob((b) => resolve(b), mime, quality);
        } catch {
          resolve(null);
        }
      });

    // 优先 WebP，不支持时回退 JPEG
    const webp = await toBlob("image/webp");
    if (webp && webp.type === "image/webp" && webp.size > 0) {
      return { blob: webp, mime: "image/webp" };
    }
    const jpeg = await toBlob("image/jpeg");
    if (jpeg && jpeg.size > 0) {
      return { blob: jpeg, mime: "image/jpeg" };
    }
    return null;
  } catch {
    return null;
  } finally {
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
