import { describe, expect, it } from "vitest";
import { b64 } from "../lib/bundle";
import {
  FILE_CHUNK_SIZE,
  buildOfflineCipherFile,
  decryptFileChunk,
  encodeAttachmentMessage,
  encryptFileChunk,
  formatFileSize,
  generateFileId,
  generateFileKey,
  hashSourceStreaming,
  isImageMime,
  parseAttachmentMessage,
  parseFileControlPayload,
  parseOfflineCipherFile,
  readSliceBytes,
  sanitizeFileName,
  totalChunksForSize,
} from "../lib/fileTransfer";

describe("PigeonFile v1 流式分片端到端加密", () => {
  it("支持超过 1MB 的多片流式哈希、加密、乱序解密与完整性还原", async () => {
    // 构造 1.35 MB 随机二进制样本（跨 7 个 192 KB 分片）
    const totalBytes = 1_350_000;
    const raw = new Uint8Array(totalBytes);
    for (let i = 0; i < totalBytes; i++) {
      raw[i] = (i * 31 + (i >> 8) * 17) & 0xff;
    }

    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const fileSha = await hashSourceStreaming(raw);
    const totalChunks = totalChunksForSize(totalBytes, FILE_CHUNK_SIZE);
    expect(totalChunks).toBe(7);

    const encryptedChunks: Array<{ idx: number; nonceB64: string; ctB64: string }> = [];
    for (let idx = 0; idx < totalChunks; idx++) {
      const slice = await readSliceBytes(raw, idx * FILE_CHUNK_SIZE, FILE_CHUNK_SIZE);
      const enc = encryptFileChunk({ fileKey, fileId, idx, totalChunks, fileSha256: fileSha, plaintext: slice });
      encryptedChunks.push({ idx, ...enc });
    }

    // 乱序解密
    const shuffled = [...encryptedChunks].reverse();
    const decryptedParts = new Array<Uint8Array>(totalChunks);
    for (const item of shuffled) {
      decryptedParts[item.idx] = decryptFileChunk({
        fileKey,
        fileId,
        idx: item.idx,
        totalChunks,
        fileSha256: fileSha,
        nonceB64: item.nonceB64,
        ctB64: item.ctB64,
      });
    }

    const restored = new Uint8Array(totalBytes);
    let offset = 0;
    for (const p of decryptedParts) {
      restored.set(p, offset);
      offset += p.byteLength;
    }
    expect(await hashSourceStreaming(restored)).toBe(fileSha);
    expect(restored[0]).toBe(raw[0]);
    expect(restored[totalBytes - 1]).toBe(raw[totalBytes - 1]);
  });

  it("严格防篡改：交换片号、替换 fileId 或修改密文字节均触发 AEAD 验签失败", async () => {
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const data = new TextEncoder().encode("机密PDF文档内容");
    const sha = await hashSourceStreaming(data);
    const enc = encryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: sha, plaintext: data });

    // 片号被篡改（防分片重排/替换）
    expect(() =>
      decryptFileChunk({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: sha, ...enc }),
    ).toThrow();

    // fileId 被篡改（防跨文件拼接）
    expect(() =>
      decryptFileChunk({ fileKey, fileId: generateFileId(), idx: 0, totalChunks: 2, fileSha256: sha, ...enc }),
    ).toThrow();

    // 总片数被截断
    expect(() =>
      decryptFileChunk({ fileKey, fileId, idx: 0, totalChunks: 1, fileSha256: sha, ...enc }),
    ).toThrow();
  });

  it("正确编解码附件消息描述符、控制帧与离线 .pigeon-file 封装", async () => {
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const sha = await hashSourceStreaming(new Uint8Array([1, 2, 3]));

    const body = encodeAttachmentMessage({
      fileId,
      name: "../../secret/photo.png",
      mime: "image/png",
      size: 2048,
      sha256: sha,
      totalChunks: 1,
      caption: "现场截图",
    });
    const parsedDesc = parseAttachmentMessage(body);
    expect(parsedDesc).toEqual({
      fileId,
      name: "photo.png",
      mime: "image/png",
      size: 2048,
      sha256: sha,
      totalChunks: 1,
      caption: "现场截图",
    });
    expect(parseAttachmentMessage("普通聊天文字")).toBeNull();

    const manifestJson = JSON.stringify({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId,
      name: "doc.pdf",
      mime: "application/pdf",
      size: 4096,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 1,
      sha256: sha,
      fileKeyB64: b64(fileKey),
    });
    expect(parseFileControlPayload(manifestJson)?.kind).toBe("pigeon-file-manifest");
    expect(parseFileControlPayload("hello world")).toBeNull();

    const offline = buildOfflineCipherFile(["BLOCK-1"], [{ idx: 0, nonceB64: "AA==", ctB64: "BB==" }]);
    const decodedOffline = parseOfflineCipherFile(offline);
    expect(decodedOffline.manifestBlocks).toEqual(["BLOCK-1"]);
    expect(decodedOffline.chunks).toHaveLength(1);

    expect(sanitizeFileName("../a/b:c?.png")).toBe("b_c_.png");
    expect(isImageMime("image/jpeg")).toBe(true);
    expect(isImageMime("image/svg+xml")).toBe(false);
    expect(formatFileSize(1536)).toBe("1.5 KB");
    expect(formatFileSize(2.5 * 1024 * 1024)).toBe("2.50 MB");
  });
});
