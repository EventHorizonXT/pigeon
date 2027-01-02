// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import {
  computeBlobUploadTimeoutMs,
  downloadEncryptedRelayBlob,
  packEncryptedBlobContainer,
  relayHttpOriginFromWsUrl,
  sha256BytesHex,
  unpackEncryptedBlobContainer,
  uploadEncryptedRelayBlob,
} from "../lib/blobBypass";
import { isAnimatedWebpOrApngBytes, maybeCompressImageFile } from "../lib/imageCompress";
import {
  deriveLocalStorageId,
  encryptFileChunk,
  encryptFileChunkRaw,
  decryptFileChunkRaw,
  encodeAttachmentMessage,
  formatOfflineStreamChunk,
  formatOfflineStreamHeader,
  generateFileId,
  generateFileKey,
  FILE_CHUNK_SIZE,
  NET_FILE_BLOCK_SIZE,
  parseAttachmentMessage,
} from "../lib/fileTransfer";
import { stableGroupIdForRoomUrl } from "../lib/roomInvite";
import { tauri } from "../lib/db";
import { b64, normalizeFpr, type BundleV2 } from "../lib/bundle";
import { DEFAULT_RELAY_BLOCK_LIMITS, randomMsgId, splitMessage, splitMessageForNetwork } from "../lib/envelope";
import { sealToBytes } from "../lib/km";
import { encodeSyncPayload, selfSyncRoomId, type SyncPayload } from "../lib/deviceSync";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import * as pqSession from "../lib/pqSession";
import { isLocalEncryptedString } from "../lib/localCrypto";
import { RelayClient, type WebSocketLike } from "../lib/relay";
import ChatView from "../components/ChatView";
import ServerModal from "../components/ServerModal";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

class FakeRelaySocket implements WebSocketLike {
  static last: FakeRelaySocket | null = null;
  url: string;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url = "") {
    this.url = url;
    FakeRelaySocket.last = this;
  }
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.onclose?.();
  }
  emit(frame: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

beforeEach(() => {
  mock = createMockTauriDb();
  localStorage.clear();
  sessionStorage.clear();
  FakeRelaySocket.last = null;
});

afterEach(async () => {
  cleanup();
  await pgp.lockIdentityAsync().catch(() => {});
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Package B1 — PGB1 encrypted blob container & zero-trust HTTP transfer", () => {
  it("packs/unpacks encrypted chunks cleanly and rejects tampered magic, count, trailing bytes, and SHA-256 mismatch", async () => {
    const fileId = generateFileId();
    const fileKey = generateFileKey();
    const plain0 = new TextEncoder().encode("chunk-zero-secret-data");
    const plain1 = new TextEncoder().encode("chunk-one-secret-data");
    const full = new Uint8Array(plain0.length + plain1.length);
    full.set(plain0, 0);
    full.set(plain1, plain0.length);
    const fileSha = sha256BytesHex(full);

    const enc0 = encryptFileChunkRaw({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, plaintext: plain0 });
    const enc1 = encryptFileChunkRaw({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: fileSha, plaintext: plain1 });
    const packed = packEncryptedBlobContainer([
      { idx: 0, nonce: enc0.nonce, ciphertext: enc0.ciphertext },
      { idx: 1, nonce: enc1.nonce, ciphertext: enc1.ciphertext },
    ]);

    const unpacked = unpackEncryptedBlobContainer(packed, 2);
    expect(unpacked).toHaveLength(2);
    expect(
      decryptFileChunkRaw({ fileKey, fileId, idx: 0, totalChunks: 2, fileSha256: fileSha, nonce: unpacked[0].nonce, ciphertext: unpacked[0].ciphertext }),
    ).toEqual(plain0);
    expect(
      decryptFileChunkRaw({ fileKey, fileId, idx: 1, totalChunks: 2, fileSha256: fileSha, nonce: unpacked[1].nonce, ciphertext: unpacked[1].ciphertext }),
    ).toEqual(plain1);

    // Reject bad magic
    const badMagic = new Uint8Array(packed);
    badMagic[0] = 0x00;
    expect(() => unpackEncryptedBlobContainer(badMagic, 2)).toThrow(/魔数/);

    // Reject wrong expected chunk count
    expect(() => unpackEncryptedBlobContainer(packed, 3)).toThrow(/分片数/);

    // Reject trailing bytes
    const withTrail = new Uint8Array(packed.length + 1);
    withTrail.set(packed, 0);
    expect(() => unpackEncryptedBlobContainer(withTrail, 2)).toThrow(/尾随/);

    // Upload verifies server receipt sha256 matches local sha256
    const goodSha = sha256BytesHex(packed);
    const blobId = "a".repeat(32);
    const badReceiptFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ blob_id: blobId, size: packed.byteLength, sha256: "b".repeat(64), expires_at: 999 }), { status: 201 }),
    );
    await expect(uploadEncryptedRelayBlob("wss://relay.example/ws", "tok1", packed, badReceiptFetch)).rejects.toThrow(/不一致/);

    // Download verifies exact size + SHA-256 against sender-signed pointer
    const tamperedBytes = new Uint8Array(packed);
    tamperedBytes[tamperedBytes.length - 1] ^= 0xff;
    const tamperedFetch = vi.fn().mockResolvedValue(new Response(tamperedBytes, { status: 200 }));
    await expect(
      downloadEncryptedRelayBlob(
        "wss://relay.example/ws",
        "tok1",
        { blobId, blobSha256: goodSha, blobSize: packed.byteLength },
        tamperedFetch,
      ),
    ).rejects.toThrow(/SHA-256 校验失败/);

    // Subpath preservation for reverse-proxied relays (prevents Bearer token exfiltration to root app)
    expect(relayHttpOriginFromWsUrl("wss://proxy.example/pigeon-relay/ws")).toBe("https://proxy.example/pigeon-relay");
    expect(relayHttpOriginFromWsUrl("wss://proxy.example/pigeon-relay//ws")).toBe("https://proxy.example/pigeon-relay");
    expect(relayHttpOriginFromWsUrl("wss://proxy.example/sub/path/")).toBe("https://proxy.example/sub/path");
    expect(relayHttpOriginFromWsUrl("ws://localhost:7347/ws")).toBe("http://localhost:7347");

    // Streaming download cancels and rejects oversized chunked responses without Content-Length (OOM DoS guard)
    let cancelled = false;
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(ctrl) {
        ctrl.enqueue(new Uint8Array(packed.byteLength + 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    const oversizedFetch = vi.fn().mockResolvedValue(new Response(hugeStream, { status: 200 }));
    await expect(
      downloadEncryptedRelayBlob(
        "wss://relay.example/ws",
        "tok1",
        { blobId, blobSha256: goodSha, blobSize: packed.byteLength },
        oversizedFetch,
      ),
    ).rejects.toThrow(/超过签名清单声明/);
    expect(cancelled).toBe(true);
  });
});

describe("Package B2 — Local smart image compression", () => {
  it("compresses eligible large raster images to WebP, skips GIF/SVG/small/original-mode, and falls back when savings < 8%", async () => {
    const bigPng = new File([new Uint8Array(300_000)], "photo.png", { type: "image/png" });
    const smallPng = new File([new Uint8Array(20_000)], "tiny.png", { type: "image/png" });
    const gifFile = new File([new Uint8Array(300_000)], "anim.gif", { type: "image/gif" });
    const svgFile = new File([new Uint8Array(300_000)], "vec.svg", { type: "image/svg+xml" });

    const encodeSpy = vi.fn(async () => ({
      blob: new Blob([new Uint8Array(80_000)], { type: "image/webp" }),
      mime: "image/webp",
    }));

    // Eligible large PNG -> compressed to photo.webp
    const res1 = await maybeCompressImageFile(bigPng, { enabled: true, encodeImpl: encodeSpy });
    expect(res1.compressed).toBe(true);
    expect(res1.file.name).toBe("photo.webp");
    expect(res1.file.type).toBe("image/webp");
    expect(res1.compressedSize).toBe(80_000);

    // Original mode (enabled: false) -> untouched
    encodeSpy.mockClear();
    const resOrig = await maybeCompressImageFile(bigPng, { enabled: false, encodeImpl: encodeSpy });
    expect(resOrig.compressed).toBe(false);
    expect(resOrig.file).toBe(bigPng);
    expect(encodeSpy).not.toHaveBeenCalled();

    // Small PNG, GIF, SVG -> skipped
    expect((await maybeCompressImageFile(smallPng, { enabled: true, encodeImpl: encodeSpy })).compressed).toBe(false);
    expect((await maybeCompressImageFile(gifFile, { enabled: true, encodeImpl: encodeSpy })).compressed).toBe(false);
    expect((await maybeCompressImageFile(svgFile, { enabled: true, encodeImpl: encodeSpy })).compressed).toBe(false);
    expect(encodeSpy).not.toHaveBeenCalled();

    // Insufficient savings (< 8%) -> keeps original file
    const weakEncode = vi.fn(async () => ({
      blob: new Blob([new Uint8Array(290_000)], { type: "image/webp" }),
      mime: "image/webp",
    }));
    const resWeak = await maybeCompressImageFile(bigPng, { enabled: true, encodeImpl: weakEncode });
    expect(resWeak.compressed).toBe(false);
    expect(resWeak.file).toBe(bigPng);

    // Animated WebP (VP8X anim bit 0x02) & APNG (acTL before IDAT) are detected and skipped
    const animWebp = new Uint8Array(30);
    animWebp.set(new TextEncoder().encode("RIFF"), 0);
    animWebp.set(new TextEncoder().encode("WEBP"), 8);
    animWebp.set(new TextEncoder().encode("VP8X"), 12);
    animWebp[16] = 10; // chunk len = 10
    animWebp[20] = 0x02; // animation flag
    expect(isAnimatedWebpOrApngBytes(animWebp)).toBe(true);

    const staticWebp = new Uint8Array(animWebp);
    staticWebp[20] = 0x10; // alpha only, no animation
    expect(isAnimatedWebpOrApngBytes(staticWebp)).toBe(false);

    // Malformed 0-length VP8X header must NOT read past chunk boundary into next FourCC
    const zeroLenVp8x = new Uint8Array(24);
    zeroLenVp8x.set([0x52, 0x49, 0x46, 0x46, 16, 0, 0, 0, 0x57, 0x45, 0x42, 0x50], 0);
    zeroLenVp8x.set([0x56, 0x50, 0x38, 0x58, 0, 0, 0, 0], 12);
    zeroLenVp8x[20] = 0x02;
    expect(isAnimatedWebpOrApngBytes(zeroLenVp8x)).toBe(false);

    const apng = new Uint8Array(32);
    apng.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    apng.set(new TextEncoder().encode("acTL"), 12);
    expect(isAnimatedWebpOrApngBytes(apng)).toBe(true);

    const staticPng = new Uint8Array(32);
    staticPng.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    staticPng.set(new TextEncoder().encode("IDAT"), 12);
    expect(isAnimatedWebpOrApngBytes(staticPng)).toBe(false);

    const animWebpFile = new File([animWebp, new Uint8Array(200_000)], "sticker.webp", { type: "image/webp" });
    const spyAnim = vi.fn(async () => ({ blob: new Blob([new Uint8Array(1000)], { type: "image/webp" }), mime: "image/webp" }));
    expect((await maybeCompressImageFile(animWebpFile, { enabled: true, encodeImpl: spyAnim })).compressed).toBe(false);
    expect(spyAnim).not.toHaveBeenCalled();
  });
});

describe("Package B1 & B3 — StoreProvider E2E blob bypass, fallback & ServerModal watermark UI", () => {
  const pass = "PkgB-Pass#2026";
  let store: ReturnType<typeof useStore>;
  function Probe({ showModal }: { showModal?: boolean }) {
    store = useStore();
    return showModal && store.unlocked ? <ServerModal onClose={() => {}} /> : null;
  }

  it("sends a 450 KiB file via 1 single WS manifest when R2/blob bypass is enabled, falls back to chunks on 503, and renders ServerModal queue watermark", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket);
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });

    const blobStore = new Map<string, Uint8Array>();
    let failBlobUpload = false;
    let holdBlobDownloadId: string | null = null;
    let holdBlobDownload: (() => void) | null = null;
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/blobs") && init?.method === "POST") {
        if (failBlobUpload) {
          return new Response(JSON.stringify({ error: { code: "internal", message: "r2 down" } }), { status: 503 });
        }
        const bytes = new Uint8Array(init.body as ArrayBuffer);
        const blobId = "0123456789abcdef0123456789abcdef";
        blobStore.set(blobId, bytes);
        return new Response(
          JSON.stringify({
            blob_id: blobId,
            size: bytes.byteLength,
            sha256: sha256BytesHex(bytes),
            expires_at: Date.now() + 3600_000,
          }),
          { status: 201 },
        );
      }
      if (url.includes("/blobs/") && (!init?.method || init.method === "GET")) {
        const id = url.split("/blobs/")[1];
        if (holdBlobDownloadId && id === holdBlobDownloadId) {
          await new Promise<void>((resolve, reject) => {
            holdBlobDownload = resolve;
            init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), {
              once: true,
            });
          });
        }
        const data = blobStore.get(id);
        if (!data) return new Response("not found", { status: 404 });
        const buf = new ArrayBuffer(data.byteLength);
        new Uint8Array(buf).set(data);
        return new Response(buf, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockFetch as unknown as typeof fetch}>
        <Probe showModal />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });
    let bob!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bob = await store.addContactFromKey(bobKey.publicKey, "Bob");
    });

    act(() => {
      store.connectRelay("wss://relay.example");
    });
    const ws = FakeRelaySocket.last!;
    await act(async () => {
      ws.emit({ type: "hello", server_name: "R2Relay", nonce: "nb1" });
      await waitFor(() => expect(ws.sent.some((f) => f.type === "auth")).toBe(true));
      ws.emit({
        type: "auth_ok",
        token: "tok_b1",
        queued: 0,
        device_sync_enabled: true,
        push_wakeup_enabled: true,
        push_enabled: false,
        blob_bypass_enabled: true,
        blob_max_bytes: 50 * 1024 * 1024,
        queue_stats: { count: 12, max_count: 2000, bytes: 1024 * 512, max_bytes: 64 * 1024 * 1024 },
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));

    // Verify ServerModal displays queue watermark & blob bypass status badge
    expect(screen.getByTestId("relay-capacity-card")).toBeTruthy();
    expect(screen.getByText(/大对象旁路已启用/)).toBeTruthy();
    expect(screen.getByText(/离线队列：12 \/ 2000 条/)).toBeTruthy();

    // Auto-ACK outgoing WS sends
    const origSend = ws.send.bind(ws);
    ws.send = (data: string) => {
      origSend(data);
      const frame = JSON.parse(data) as Record<string, unknown>;
      if (frame.type === "send" && typeof frame.msg_id === "string") {
        setTimeout(() => {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }, 5);
      }
    };

    // 1. Send a 450 KiB (3-chunk) file -> should upload 1 PGB1 blob and emit ONLY 1 WS `send` frame (manifest only!)
    ws.sent.length = 0;
    const bigPayload = new Uint8Array(450 * 1024);
    for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = i & 0xff;
    await act(async () => {
      await store.sendFile({ contact: bob }, { name: "big.bin", type: "application/octet-stream", data: bigPayload });
    });
    const sendFramesBypass = ws.sent.filter((f) => f.type === "send");
    expect(sendFramesBypass).toHaveLength(1);
    expect(blobStore.size).toBe(1);

    // 2. When /blobs returns 503 -> seamlessly falls back to 192 KiB WS chunks (1 manifest + 3 chunks = 4 WS send frames)
    failBlobUpload = true;
    ws.sent.length = 0;
    await act(async () => {
      await store.sendFile({ contact: bob }, { name: "fallback.bin", type: "application/octet-stream", data: bigPayload });
    });
    const sendFramesFallback = ws.sent.filter((f) => f.type === "send");
    expect(sendFramesFallback).toHaveLength(4);

    // 2b. Small <= 192 KiB file stays on universal WS chunks (compatible with older clients & avoids extra HTTP roundtrip)
    failBlobUpload = false;
    ws.sent.length = 0;
    const smallPayload = new Uint8Array(64 * 1024);
    await act(async () => {
      await store.sendFile({ contact: bob }, { name: "small.bin", type: "application/octet-stream", data: smallPayload });
    });
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(2); // 1 manifest + 1 chunk

    // 2c. Toggling useRelayBlobBypass = false forces legacy compatible WS chunks even for 450 KiB files
    await act(async () => {
      await store.setSetting("useRelayBlobBypass", false);
    });
    ws.sent.length = 0;
    await act(async () => {
      await store.sendFile({ contact: bob }, { name: "compat.bin", type: "application/octet-stream", data: bigPayload });
    });
    expect(ws.sent.filter((f) => f.type === "send")).toHaveLength(4);
    await act(async () => {
      await store.setSetting("useRelayBlobBypass", true);
    });

    // 2d. Retrying a failed multi-chunk file (isStreamInput) when /blobs returns 503 MUST reuse packed chunks and NOT emit 0-byte empty chunks!
    const bobMessages = store.messages[String(bob.id)] ?? [];
    const lastOutMsg = [...bobMessages].reverse().find((m) => m.direction === "out");
    expect(lastOutMsg).toBeTruthy();
    if (lastOutMsg) {
      mock.db.messages.find((m) => m.id === lastOutMsg.id)!.status = "failed";
      await act(async () => {
        await store.refresh();
      });
      const failedLastOut = (store.messages[String(bob.id)] ?? []).find((m) => m.id === lastOutMsg.id)!;
      failBlobUpload = true;
      ws.sent.length = 0;
      await act(async () => {
        await store.retryMessage(failedLastOut);
      });
      const retryFrames = ws.sent.filter((f) => f.type === "send");
      expect(retryFrames).toHaveLength(4);
      // Every chunk frame must carry full encrypted chunk payload (>> 100 KB), NOT 0-byte empty chunk
      const chunkBlocksSizes = retryFrames.slice(1).map((f) => JSON.stringify(f.blocks).length);
      expect(chunkBlocksSizes[0]).toBeGreaterThan(100_000);
      expect(chunkBlocksSizes[1]).toBeGreaterThan(100_000);
      failBlobUpload = false;
    }

    // 3. Refresh watermark button sends queue_stats WS frame and updates UI
    ws.sent.length = 0;
    fireEvent.click(screen.getByRole("button", { name: "刷新水位" }));
    await waitFor(() => expect(ws.sent.some((f) => f.type === "queue_stats")).toBe(true));
    const qsReq = ws.sent.find((f) => f.type === "queue_stats")!;
    await act(async () => {
      ws.emit({
        type: "queue_stats_ok",
        req_id: qsReq.req_id,
        count: 42,
        max_count: 2000,
        bytes: 2 * 1024 * 1024,
        max_bytes: 64 * 1024 * 1024,
        blob_bypass_enabled: true,
        blob_max_bytes: 50 * 1024 * 1024,
      });
    });
    await waitFor(() => expect(screen.getByText(/离线队列：42 \/ 2000 条/)).toBeTruthy());

    // 4. Receiver-side E2E blob bypass: Bob sends a signed manifest pointing to a 2-chunk PGB1 blob -> Alice downloads, verifies SHA-256, AEAD decrypts, and marks ready!
    const rxPlain = new Uint8Array(210 * 1024);
    for (let i = 0; i < rxPlain.length; i++) rxPlain[i] = (i * 7 + 3) & 0xff;
    const rxSha = sha256BytesHex(rxPlain);
    const rxFileId = generateFileId();
    const rxFileKey = generateFileKey();
    const rxEnc0 = encryptFileChunkRaw({
      fileKey: rxFileKey,
      fileId: rxFileId,
      idx: 0,
      totalChunks: 2,
      fileSha256: rxSha,
      plaintext: rxPlain.subarray(0, FILE_CHUNK_SIZE),
    });
    const rxEnc1 = encryptFileChunkRaw({
      fileKey: rxFileKey,
      fileId: rxFileId,
      idx: 1,
      totalChunks: 2,
      fileSha256: rxSha,
      plaintext: rxPlain.subarray(FILE_CHUNK_SIZE),
    });
    const rxPgb1 = packEncryptedBlobContainer([
      { idx: 0, nonce: rxEnc0.nonce, ciphertext: rxEnc0.ciphertext },
      { idx: 1, nonce: rxEnc1.nonce, ciphertext: rxEnc1.ciphertext },
    ]);
    const rxBlobId = "fedcba9876543210fedcba9876543210";
    const rxBlobSha = sha256BytesHex(rxPgb1);
    // Simulate transient 404/503 on first download attempt, then restore blob and verify retryIncomingFileDownload recovers cleanly!
    let rxStorageId = "";

    const alicePub = store.identity!.publicKey;
    const aliceFpr = store.identity!.fingerprint.toLowerCase();
    const bobFpr = bobKey.fingerprint.toLowerCase();
    const [f1, f2] = [aliceFpr, bobFpr].sort();
    const dmRoomId = `relay-dm:${f1}:${f2}`;
    const rxManifestMsgId = "RX_BYPASS_MAN_1";
    const rxManifestJson = JSON.stringify({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: rxFileId,
      name: "from-bob.bin",
      mime: "application/octet-stream",
      size: rxPlain.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: rxSha,
      fileKeyB64: b64(rxFileKey),
      blobBypass: { blobId: rxBlobId, blobSha256: rxBlobSha, blobSize: rxPgb1.byteLength },
    });
    const rxEncoded = pgp.encodePgpContext({
      text: rxManifestJson,
      from: bobFpr,
      roomId: dmRoomId,
      msgId: rxManifestMsgId,
      recipients: [aliceFpr],
      ts: Date.now(),
    });
    const rxCt = await pgp.encryptAndSignWithKey(rxEncoded, alicePub, bobKey.privateKey, pass);
    const rxBlocks = splitMessage(rxCt, { chunkSize: 1200, msgId: rxManifestMsgId }).map((b) => b.text);

    await act(async () => {
      ws.emit({
        type: "message",
        from: bobFpr,
        msg_id: rxManifestMsgId,
        blocks: rxBlocks,
        queue_id: 99,
        queued_at: Date.now(),
      });
    });

    await waitFor(
      () => {
        const entry = Object.values(store.fileTransfers).find((t) => t.fileId === rxFileId);
        expect(entry?.status).toBe("error");
        rxStorageId = entry?.storageId ?? "";
      },
      { timeout: 5000 },
    );

    // Now make the blob available and click/call retryIncomingFileDownload -> completes & removes file_transfers row (no leaked fileKeyB64!)
    blobStore.set(rxBlobId, rxPgb1);
    await act(async () => {
      await store.retryIncomingFileDownload!(rxStorageId);
    });

    await waitFor(
      () => {
        const entry = Object.values(store.fileTransfers).find((t) => t.fileId === rxFileId);
        expect(entry?.status).toBe("ready");
      },
      { timeout: 5000 },
    );
    expect(mock.db.fileTransfers.has(rxStorageId)).toBe(false);

    // 5. CLIENT-1: Cancelling an actively downloading PGB1 attachment cleans file_transfers (zero fileKeyB64 leak),
    // sets canRetryDownload=false, and does NOT resurrect on lock/unlock!
    const cancelFileId = generateFileId();
    const cancelBlobId = "11223344556677889900aabbccddeeff";
    holdBlobDownloadId = cancelBlobId;
    holdBlobDownload = null;
    const cancelManifestMsgId = "RX_CANCEL_MAN_1";
    const cancelManifestJson = JSON.stringify({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: cancelFileId,
      name: "cancel-me.bin",
      mime: "application/octet-stream",
      size: rxPlain.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: rxSha,
      fileKeyB64: b64(rxFileKey),
      blobBypass: { blobId: cancelBlobId, blobSha256: rxBlobSha, blobSize: rxPgb1.byteLength },
    });
    try {
      const cancelEncoded = pgp.encodePgpContext({
        text: cancelManifestJson,
        from: bobFpr,
        roomId: dmRoomId,
        msgId: cancelManifestMsgId,
        recipients: [aliceFpr],
        ts: Date.now(),
      });
      const cancelCt = await pgp.encryptAndSignWithKey(cancelEncoded, alicePub, bobKey.privateKey, pass);
      const cancelBlocks = splitMessage(cancelCt, { chunkSize: 1200, msgId: cancelManifestMsgId }).map((b) => b.text);
      await act(async () => {
        ws.emit({
          type: "message",
          from: bobFpr,
          msg_id: cancelManifestMsgId,
          blocks: cancelBlocks,
          queue_id: 100,
          queued_at: Date.now(),
        });
      });
      let cancelStorageId = "";
      await waitFor(() => {
        const entry = Object.values(store.fileTransfers).find((t) => t.fileId === cancelFileId);
        expect(entry?.status).toBe("receiving");
        expect(entry?.canRetryDownload).toBe(true);
        expect(holdBlobDownload).toBeTruthy();
        cancelStorageId = entry?.storageId ?? "";
      });
      act(() => {
        store.cancelFileTransfer(cancelStorageId);
      });
      await waitFor(() => {
        const entry = store.fileTransfers[cancelStorageId];
        expect(entry?.status).toBe("cancelled");
        expect(entry?.canRetryDownload).toBe(false);
        expect(entry?.error).toBe("已取消下载");
      });
      await waitFor(() => expect(mock.db.fileTransfers.has(cancelStorageId)).toBe(false));
      if (holdBlobDownload) (holdBlobDownload as () => void)();
    } finally {
      holdBlobDownloadId = null;
    }
  }, 30000);

  it("M-4: detects APNG even when >256 KiB metadata precedes acTL and treats truncated PNG headers conservatively", async () => {
    const buildPngWithChunks = (chunks: Array<{ tag: string; dataLen: number }>) => {
      const totalLen = 8 + chunks.reduce((acc, c) => acc + 12 + c.dataLen, 0);
      const out = new Uint8Array(totalLen);
      out.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
      const view = new DataView(out.buffer);
      let off = 8;
      for (const c of chunks) {
        view.setUint32(off, c.dataLen, false);
        for (let i = 0; i < 4; i++) out[off + 4 + i] = c.tag.charCodeAt(i);
        off += 12 + c.dataLen;
      }
      return out;
    };

    // APNG whose acTL sits AFTER a 270 KiB tEXt metadata block (beyond the 256 KiB initial sample)
    const largeMetaApng = buildPngWithChunks([
      { tag: "IHDR", dataLen: 13 },
      { tag: "tEXt", dataLen: 270_000 },
      { tag: "acTL", dataLen: 8 },
      { tag: "IDAT", dataLen: 64 },
      { tag: "IEND", dataLen: 0 },
    ]);
    // Truncated 256 KiB header check conservatively returns true
    expect(isAnimatedWebpOrApngBytes(largeMetaApng.slice(0, 262_144), true)).toBe(true);
    // Full-file maybeCompressImageFile hops chunks past 256 KiB, finds acTL, and preserves original without invoking encoder
    const encodeApngSpy = vi.fn(async () => ({ blob: new Blob([new Uint8Array(100)], { type: "image/webp" }), mime: "image/webp" }));
    const apngFile = new File([largeMetaApng], "large-meta.png", { type: "image/png" });
    const apngRes = await maybeCompressImageFile(apngFile, { enabled: true, encodeImpl: encodeApngSpy });
    expect(apngRes.compressed).toBe(false);
    expect(apngRes.file).toBe(apngFile);
    expect(encodeApngSpy).not.toHaveBeenCalled();

    // Static PNG with >256 KiB metadata before IDAT is NOT misclassified as animated -> invokes encoder cleanly
    const encodeStaticSpy = vi.fn(async () => ({ blob: new Blob([new Uint8Array(100)], { type: "image/webp" }), mime: "image/webp" }));
    const largeMetaStaticPng = buildPngWithChunks([
      { tag: "IHDR", dataLen: 13 },
      { tag: "tEXt", dataLen: 270_000 },
      { tag: "IDAT", dataLen: 64 },
      { tag: "IEND", dataLen: 0 },
    ]);
    const staticFile = new File([largeMetaStaticPng], "large-static.png", { type: "image/png" });
    const staticRes = await maybeCompressImageFile(staticFile, { enabled: true, encodeImpl: encodeStaticSpy });
    expect(encodeStaticSpy).toHaveBeenCalledTimes(1);
    expect(staticRes.compressed).toBe(true);
  });

  it("I-2, M-1, M-2 & M-5: cancels during POST /blobs, aborts on relay switch A->B (0 frames to B), merges early delivered receipt, and shows bytePct & refresh failure", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let releaseHoldPost: (() => void) | null = null;
    let holdNextPost = false;
    let postAbortedCount = 0;
    const postHosts: string[] = [];

    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/blobs") && method === "POST") {
        postHosts.push(new URL(url).host);
        if (holdNextPost) {
          await new Promise<void>((resolve, reject) => {
            const onAbort = () => {
              postAbortedCount += 1;
              reject(new DOMException("Aborted", "AbortError"));
            };
            if (init?.signal?.aborted) {
              onAbort();
              return;
            }
            init?.signal?.addEventListener("abort", onAbort, { once: true });
            releaseHoldPost = () => {
              init?.signal?.removeEventListener("abort", onAbort);
              resolve();
            };
          });
        }
        const bytes = init?.body instanceof Uint8Array ? init.body : new Uint8Array(await new Response(init?.body).arrayBuffer());
        return new Response(
          JSON.stringify({ blob_id: "ab".repeat(16), size: bytes.byteLength, sha256: sha256BytesHex(bytes), expires_at: Date.now() + 3600_000 }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchStub);

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    const { rerender } = render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i2-m1-m2-m5-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
    });
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "Bob");
    });

    const connectTo = async (wsUrl: string, token: string) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      await act(async () => {
        ws.emit({ type: "hello", server_name: wsUrl, nonce: `n_${token}` });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          queue_stats: { count: 90, max_count: 100, bytes: 1024, max_bytes: 10240 },
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      ws.sent.length = 0;
      return ws;
    };

    const wsA = await connectTo("wss://relay-a.example", "tok_a");
    // Render ChatView so M-2 cancel button during POST /blobs is exercised in real UI
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
        <ChatView contact={bobContact} input="" setInput={() => {}} />
      </StoreProvider>,
    );

    const payload = new Uint8Array(450 * 1024);
    payload.fill(0x5a);

    // M-2: Cancel while POST /blobs is pending -> cancel button visible & aborts HTTP upload with 0 WS frames
    holdNextPost = true;
    releaseHoldPost = null;
    const cancelOutcome = store
      .sendFile({ contact: bobContact }, { name: "cancel-upload.bin", type: "application/octet-stream", data: payload })
      .then(() => null, (e) => e as Error);
    // Ensure key_lookup doesn't stall
    await waitFor(() => {
      const kl = wsA.sent.find((f) => f.type === "key_lookup");
      if (kl) wsA.emit({ type: "key", fingerprint: String(kl.fingerprint), public_key: bobKey.publicKey, bundle: null });
      expect(releaseHoldPost).toBeTruthy();
    }, { timeout: 5000 });
    const cancelBtn = await screen.findByRole("button", { name: "取消" });
    fireEvent.click(cancelBtn);
    expect((await cancelOutcome)?.message).toMatch(/取消/);
    expect(postAbortedCount).toBe(1);
    expect(wsA.sent.filter((f) => f.type === "send")).toHaveLength(0);

    // I-2: Switch from Relay A -> Relay B while POST /blobs to Relay A is pending -> 0 frames to A, 0 frames to B, message failed & retryable
    holdNextPost = true;
    releaseHoldPost = null;
    wsA.sent.length = 0;
    const switchOutcome = store
      .sendFile({ contact: bobContact }, { name: "switch-relay.bin", type: "application/octet-stream", data: payload })
      .then(() => null, (e) => e as Error);
    await waitFor(() => expect(releaseHoldPost).toBeTruthy(), { timeout: 5000 });

    const wsB = await connectTo("wss://relay-b.example", "tok_b");
    expect((await switchOutcome)?.message).toMatch(/中继连接已切换/);
    expect(wsA.sent.filter((f) => f.type === "send")).toHaveLength(0);
    expect(wsB.sent.filter((f) => f.type === "send")).toHaveLength(0);
    const failedMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("switch-relay.bin"));
    expect(failedMsg?.status).toBe("failed");

    // M-1: Single-manifest bypass file receives sent_ack(queued:true), then delivered 10ms later while still sending -> final status MUST be "sent" in both memory and DB!
    holdNextPost = false;
    wsB.sent.length = 0;
    const origSendB = wsB.send.bind(wsB);
    wsB.send = (data: string) => {
      origSendB(data);
      const frame = JSON.parse(data);
      if (frame.type === "key_lookup") {
        wsB.emit({ type: "key", fingerprint: frame.fingerprint, public_key: bobKey.publicKey, bundle: null });
      }
      if (frame.type === "send") {
        wsB.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
        setTimeout(() => {
          wsB.emit({ type: "delivered", msg_id: frame.msg_id, to: frame.to });
        }, 10);
      }
    };
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "fast-delivered.bin", type: "application/octet-stream", data: payload });
    });
    await waitFor(() => {
      const deliveredMem = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("fast-delivered.bin"));
      expect(deliveredMem?.status).toBe("sent");
      const deliveredDb = mock.db.messages.find((m) => m.id === deliveredMem?.id);
      expect(deliveredDb?.status).toBe("sent");
    });

    // M-5: ServerModal displays bytePct (10%) separately from countPct (90%) and surfaces refresh failure
    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
        <ServerModal onClose={() => {}} />
      </StoreProvider>,
    );
    const capCard = await screen.findByTestId("relay-capacity-card");
    expect(capCard.textContent).toContain("90 / 100 条（90%）");
    expect(capCard.textContent).toContain("（10%）");
    expect(capCard.querySelector('[role="progressbar"]')?.getAttribute("aria-valuenow")).toBe("90");
    // Click refresh while wsB does not answer queue_stats -> wait for timeout/null warning
    wsB.send = (data: string) => origSendB(data);
    fireEvent.click(screen.getByRole("button", { name: "刷新水位" }));
    await waitFor(
      () => expect(capCard.textContent).toContain("刷新水位超时"),
      { timeout: 7000 },
    );
  }, 35000);

  it("I-2 (inbound sourceRelayUrl), I-3 (manual reconnect resumes hung GET) & I-4 (mid-transfer retiring-key prune succeeds despite workspaceEpoch bump)", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    const rxPlain = new Uint8Array(FILE_CHUNK_SIZE + 50_000);
    for (let i = 0; i < rxPlain.length; i++) rxPlain[i] = (i * 29 + 3) & 0xff;
    const rxSha = sha256BytesHex(rxPlain);
    const rxFileId = generateFileId();
    const rxFileKey = generateFileKey();
    const rxC0 = encryptFileChunkRaw({ fileKey: rxFileKey, fileId: rxFileId, idx: 0, totalChunks: 2, fileSha256: rxSha, plaintext: rxPlain.slice(0, FILE_CHUNK_SIZE) });
    const rxC1 = encryptFileChunkRaw({ fileKey: rxFileKey, fileId: rxFileId, idx: 1, totalChunks: 2, fileSha256: rxSha, plaintext: rxPlain.slice(FILE_CHUNK_SIZE) });
    const rxPgb1 = packEncryptedBlobContainer([
      { idx: 0, nonce: rxC0.nonce, ciphertext: rxC0.ciphertext },
      { idx: 1, nonce: rxC1.nonce, ciphertext: rxC1.ciphertext },
    ]);
    const rxBlobSha = sha256BytesHex(rxPgb1);
    const rxBlobId1 = "10".repeat(16);
    const rxBlobId2 = "20".repeat(16);

    let get1Aborted = false;
    let releaseGet2: (() => void) | null = null;
    let getCallsForBlob1 = 0;
    const getHostsForBlob2: string[] = [];
    let allowBlob2OnA = false;

    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const u = new URL(url);
      if (u.pathname === `/blobs/${rxBlobId1}`) {
        getCallsForBlob1 += 1;
        if (getCallsForBlob1 === 1) {
          // Hang GET #1 until aborted by manual reconnect (I-3)
          await new Promise<void>((_res, reject) => {
            init?.signal?.addEventListener("abort", () => {
              get1Aborted = true;
              reject(new DOMException("Aborted", "AbortError"));
            }, { once: true });
          });
        }
        // Hold GET #2 briefly so we can run pruneExpiredRetiringKeys() mid-transfer (I-4)
        await new Promise<void>((resolve) => {
          releaseGet2 = resolve;
        });
        return new Response(rxPgb1, { status: 200 });
      }
      if (u.pathname === `/blobs/${rxBlobId2}`) {
        getHostsForBlob2.push(u.host);
        if (!allowBlob2OnA) {
          return new Response("server error", { status: 500 });
        }
        return new Response(rxPgb1, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchStub);

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i3-i4-test-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
      // Rotate once so Alice has a retiring key we can prune mid-download (I-4)
      await store.rotateKeys({ graceDays: 1, silent: true });
    });
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    await act(async () => {
      await store.addContactFromKey(bobKey.publicKey, "Bob");
    });
    const aliceFpr = store.identity!.fingerprint.toLowerCase();
    const alicePub = store.identity!.publicKey;
    const bobFpr = bobKey.fingerprint.toLowerCase();
    const dmRoomId = `relay-dm:${[aliceFpr, bobFpr].sort().join(":")}`;

    const connectRelayUrl = async (wsUrl: string, token: string) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      await act(async () => {
        ws.emit({ type: "hello", server_name: wsUrl, nonce: `n_${token}` });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const wsA1 = await connectRelayUrl("wss://relay-a.example", "tok_a1");

    const emitManifest = async (ws: FakeRelaySocket, fileId: string, blobId: string, msgId: string, qid: number) => {
      const mJson = JSON.stringify({
        kind: "pigeon-file-manifest",
        v: 1,
        fileId,
        name: `${msgId}.bin`,
        mime: "application/octet-stream",
        size: rxPlain.byteLength,
        chunkSize: FILE_CHUNK_SIZE,
        totalChunks: 2,
        sha256: rxSha,
        fileKeyB64: b64(rxFileKey),
        blobBypass: { blobId, blobSha256: rxBlobSha, blobSize: rxPgb1.byteLength },
      });
      const enc = pgp.encodePgpContext({ text: mJson, from: bobFpr, roomId: dmRoomId, msgId, recipients: [aliceFpr], ts: Date.now() });
      const ct = await pgp.encryptAndSignWithKey(enc, alicePub, bobKey.privateKey, pass);
      const blocks = splitMessage(ct, { chunkSize: 1200, msgId }).map((b) => b.text);
      await act(async () => {
        ws.emit({ type: "message", from: bobFpr, msg_id: msgId, blocks, queue_id: qid, queued_at: Date.now() });
      });
    };

    await emitManifest(wsA1, rxFileId, rxBlobId1, "I3_MAN_1", 11);
    await waitFor(() => expect(getCallsForBlob1).toBe(1), { timeout: 5000 });

    // I-3: Manually disconnect & reconnect to the SAME Relay A while GET #1 is still pending
    act(() => store.disconnectRelay());
    await connectRelayUrl("wss://relay-a.example", "tok_a2");
    await waitFor(() => {
      expect(get1Aborted).toBe(true);
      expect(getCallsForBlob1).toBe(2);
      expect(releaseGet2).toBeTruthy();
    }, { timeout: 5000 });

    // I-4: Trigger retiring-key prune mid-download (bumps mock.db.workspaceEpoch!), then let GET #2 write chunks & finalize
    const epochBeforePrune = mock.db.workspaceEpoch;
    await act(async () => {
      const pruned = await store.pruneExpiredRetiringKeys!(Date.now() + 3 * 86_400_000);
      expect(pruned).toBe(true);
    });
    expect(mock.db.workspaceEpoch).not.toBe(epochBeforePrune);

    (releaseGet2 as unknown as () => void)();
    let sid1 = "";
    await waitFor(() => {
      const entry = Object.values(store.fileTransfers).find((t) => t.fileId === rxFileId);
      expect(entry?.status).toBe("ready");
      sid1 = entry?.storageId ?? "";
    }, { timeout: 5000 });
    expect(mock.db.fileTransfers.has(sid1)).toBe(false);

    // I-2 (inbound sourceRelayUrl): Receive manifest #2 on Relay A (initial GET fails 503) -> switch to Relay B -> ZERO GETs to B -> switch back to A -> completes!
    const rxFileId2 = generateFileId();
    const rx2C0 = encryptFileChunkRaw({ fileKey: rxFileKey, fileId: rxFileId2, idx: 0, totalChunks: 2, fileSha256: rxSha, plaintext: rxPlain.slice(0, FILE_CHUNK_SIZE) });
    const rx2C1 = encryptFileChunkRaw({ fileKey: rxFileKey, fileId: rxFileId2, idx: 1, totalChunks: 2, fileSha256: rxSha, plaintext: rxPlain.slice(FILE_CHUNK_SIZE) });
    const rx2Pgb1 = packEncryptedBlobContainer([
      { idx: 0, nonce: rx2C0.nonce, ciphertext: rx2C0.ciphertext },
      { idx: 1, nonce: rx2C1.nonce, ciphertext: rx2C1.ciphertext },
    ]);
    const rx2BlobSha = sha256BytesHex(rx2Pgb1);
    const origFetch = fetchStub.getMockImplementation()!;
    fetchStub.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (new URL(url).pathname === `/blobs/${rxBlobId2}`) {
        getHostsForBlob2.push(new URL(url).host);
        if (!allowBlob2OnA) {
          return new Response("server error", { status: 500 });
        }
        return new Response(rx2Pgb1, { status: 200 });
      }
      return origFetch(input, init);
    });

    const m2Json = JSON.stringify({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: rxFileId2,
      name: "source-bound.bin",
      mime: "application/octet-stream",
      size: rxPlain.byteLength,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: 2,
      sha256: rxSha,
      fileKeyB64: b64(rxFileKey),
      blobBypass: { blobId: rxBlobId2, blobSha256: rx2BlobSha, blobSize: rx2Pgb1.byteLength },
    });
    const enc2 = pgp.encodePgpContext({ text: m2Json, from: bobFpr, roomId: dmRoomId, msgId: "I2_IN_MAN", recipients: [aliceFpr], ts: Date.now() });
    const ct2 = await pgp.encryptAndSignWithKey(enc2, alicePub, bobKey.privateKey, pass);
    const blocks2 = splitMessage(ct2, { chunkSize: 1200, msgId: "I2_IN_MAN" }).map((b) => b.text);
    await act(async () => {
      FakeRelaySocket.last!.emit({ type: "message", from: bobFpr, msg_id: "I2_IN_MAN", blocks: blocks2, queue_id: 12, queued_at: Date.now() });
    });

    let sid2 = "";
    await waitFor(() => {
      const entry = Object.values(store.fileTransfers).find((t) => t.fileId === rxFileId2);
      expect(entry?.status).toBe("error");
      sid2 = entry?.storageId ?? "";
    }, { timeout: 5000 });
    expect(getHostsForBlob2).toEqual(["relay-a.example"]);

    // Switch to Relay B -> neither auto-resume nor manual retry hits Relay B!
    await connectRelayUrl("wss://relay-b.example", "tok_b2");
    await act(async () => {
      await store.retryIncomingFileDownload!(sid2);
    });
    expect(getHostsForBlob2).toEqual(["relay-a.example"]);

    // Switch back to Relay A -> auto-resume downloads from Relay A & completes!
    allowBlob2OnA = true;
    await connectRelayUrl("wss://relay-a.example", "tok_a3");
    await waitFor(() => {
      expect(store.fileTransfers[sid2]?.status).toBe("ready");
    }, { timeout: 5000 });
    expect(getHostsForBlob2).toEqual(["relay-a.example", "relay-a.example"]);
    expect(mock.db.fileTransfers.has(sid2)).toBe(false);
  }, 35000);

  it("M-1a: multi-chunk queued attachment stays queued until every queued chunk receives late delivered, then upgrades parent to sent in memory and DB", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "m1a-multi-chunk-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "Bob");
    });

    act(() => store.connectRelay("wss://relay-m1a.example"));
    const ws = FakeRelaySocket.last!;
    const origSend = ws.send.bind(ws);
    const queuedSendMsgIds: string[] = [];
    ws.send = (data: string) => {
      origSend(data);
      const frame = JSON.parse(data);
      if (frame.type === "key_lookup") {
        ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: bobKey.publicKey, bundle: null });
      } else if (frame.type === "send") {
        queuedSendMsgIds.push(String(frame.msg_id));
        ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
      }
    };
    await act(async () => {
      ws.emit({ type: "hello", server_name: "RelayM1a", nonce: "nm1a" });
      await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
      ws.emit({ type: "auth_ok", token: "tok_m1a", queued: 0 });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));

    // 450 KiB -> 1 manifest + 3 chunks = 4 queued packets
    const payload = new Uint8Array(450 * 1024);
    payload.fill(0x3c);
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "multi-late-delivered.bin", type: "application/octet-stream", data: payload });
    });
    expect(queuedSendMsgIds).toHaveLength(4);

    const findParentMem = () =>
      (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("multi-late-delivered.bin"));
    const parentInitial = findParentMem()!;
    expect(parentInitial.status).toBe("queued");
    expect(mock.db.messages.find((m) => m.id === parentInitial.id)?.status).toBe("queued");

    const bobFpr = bobKey.fingerprint.toLowerCase();
    // Deliver manifest + first 2 chunks AFTER sendFile finished -> parent MUST stay queued until final chunk delivers
    for (let i = 0; i < 3; i++) {
      await act(async () => {
        ws.emit({ type: "delivered", msg_id: queuedSendMsgIds[i], to: bobFpr });
      });
      expect(findParentMem()?.status).toBe("queued");
    }
    // Deliver final chunk -> parent monotonically upgrades to "sent" in both memory and DB!
    await act(async () => {
      ws.emit({ type: "delivered", msg_id: queuedSendMsgIds[3], to: bobFpr });
    });
    await waitFor(() => expect(findParentMem()?.status).toBe("sent"));
    expect(mock.db.messages.find((m) => m.id === parentInitial.id)?.status).toBe("sent");

    // Round-3 M-1a timing test: manifest gets delivered IMMEDIATELY while chunks are still sending (and/or after parent settles to queued),
    // yet chunks 0..2 are queued -> parent MUST stay "queued" until ALL 3 chunks deliver, then upgrade cleanly to "sent"!
    const queuedSendMsgIds2: string[] = [];
    ws.send = (data: string) => {
      origSend(data);
      const frame = JSON.parse(data);
      if (frame.type === "key_lookup") {
        ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: bobKey.publicKey, bundle: null });
      } else if (frame.type === "send") {
        queuedSendMsgIds2.push(String(frame.msg_id));
        const isManifest = queuedSendMsgIds2.length === 1;
        ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: !isManifest });
        if (isManifest) {
          // Emit manifest delivered mid-flight while chunks are still being sent!
          setTimeout(() => {
            ws.emit({ type: "delivered", msg_id: frame.msg_id, to: frame.to });
          }, 5);
        }
      }
    };
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "manifest-early-chunk-late.bin", type: "application/octet-stream", data: payload });
    });
    expect(queuedSendMsgIds2).toHaveLength(4);
    const findParent2 = () =>
      (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("manifest-early-chunk-late.bin"));
    // Even though manifest got delivered during sending, 3 chunks are still queued -> MUST be "queued"!
    expect(findParent2()?.status).toBe("queued");
    // Even a duplicate late manifest delivered MUST NOT prematurely flip parent to "sent"!
    await act(async () => {
      ws.emit({ type: "delivered", msg_id: queuedSendMsgIds2[0], to: bobFpr });
    });
    expect(findParent2()?.status).toBe("queued");
    // Deliver chunks 0 & 1 -> still queued
    for (const idx of [1, 2]) {
      await act(async () => {
        ws.emit({ type: "delivered", msg_id: queuedSendMsgIds2[idx], to: bobFpr });
      });
      expect(findParent2()?.status).toBe("queued");
    }
    // Deliver final chunk 2 -> upgrades parent monotonically to "sent" in memory & DB!
    await act(async () => {
      ws.emit({ type: "delivered", msg_id: queuedSendMsgIds2[3], to: bobFpr });
    });
    await waitFor(() => expect(findParent2()?.status).toBe("sent"));
    expect(mock.db.messages.find((m) => m.id === findParent2()!.id)?.status).toBe("sent");
  }, 25000);

  it("I-6, I-7, I-8 & M-2: persists multi-packet attachment receipts across lock/unlock, paces PGB1 reconnect resume + 429 retry, scales upload timeout, and never stamps stale ServerModal stats", async () => {
    // I-8: upload timeout scales with payload size (60s floor, 40 MiB > 5m for slow 5 Mbps uplink, capped at 15m)
    expect(computeBlobUploadTimeoutMs(0)).toBe(60_000);
    expect(computeBlobUploadTimeoutMs(512 * 1024)).toBeGreaterThanOrEqual(60_000);
    expect(computeBlobUploadTimeoutMs(40 * 1024 * 1024)).toBeGreaterThan(300_000);
    expect(computeBlobUploadTimeoutMs(500 * 1024 * 1024)).toBeLessThanOrEqual(15 * 60_000);

    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    const { rerender } = render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "i6-i7-m2-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "Bob");
    });

    const connectRelaySession = async (wsUrl: string, token: string, onSend?: (ws: FakeRelaySocket, frame: Record<string, unknown>) => void) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: bobKey.publicKey, bundle: null });
        } else if (frame.type === "send") {
          onSend?.(ws, frame);
        }
      };
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayI6I7",
          nonce: `n_${token}`,
          blob_bypass: { enabled: true, max_bytes: 50 * 1024 * 1024, max_total_bytes: 8 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const queuedIds: string[] = [];
    await connectRelaySession("wss://relay-i6i7.example", "tok_i6_1", (ws, frame) => {
      queuedIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });

    // I-6: Send 450 KiB multi-chunk attachment (1 manifest + 3 chunks) -> lock -> unlock -> reconnect same relay
    const payload = new Uint8Array(450 * 1024);
    payload.fill(0x5a);
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "persist-receipts.bin", type: "application/octet-stream", data: payload });
    });
    expect(queuedIds).toHaveLength(4);
    expect(mock.db.settings.has("pendingAttachmentDeliveriesEnc")).toBe(true);

    // Lock & unlock -> persisted pending attachment tracker MUST restore before relay connects
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const ws2 = await connectRelaySession("wss://relay-i6i7.example", "tok_i6_2");

    const findPersistParent = () =>
      (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("persist-receipts.bin"));
    expect(findPersistParent()?.status).toBe("queued");

    // Emit manifest delivered ONLY -> MUST NOT prematurely upgrade parent to "sent"
    const bobFpr = bobKey.fingerprint.toLowerCase();
    await act(async () => {
      ws2.emit({ type: "delivered", msg_id: queuedIds[0], to: bobFpr });
    });
    expect(findPersistParent()?.status).toBe("queued");

    // Emit chunks 1..3 delivered -> upgrades parent monotonically to "sent"
    for (let i = 1; i < 4; i++) {
      await act(async () => {
        ws2.emit({ type: "delivered", msg_id: queuedIds[i], to: bobFpr });
      });
    }
    await waitFor(() => expect(findPersistParent()?.status).toBe("sent"));

    // I-7: Bounded concurrent PGB1 download scheduler (max 2 concurrent) + HTTP 429 automatic Retry-After reschedule
    const aliceFpr = store.identity!.fingerprint.toLowerCase();
    const alicePub = store.identity!.publicKey;
    const dmRoomId = `relay-dm:${[aliceFpr, bobFpr].sort().join(":")}`;

    let activeGets = 0;
    let maxConcurrentGets = 0;
    const blobPayloads = new Map<string, Uint8Array>();
    const blob429Left = new Map<string, number>();

    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const blobId = new URL(url).pathname.replace(/^\/blobs\//, "");
      activeGets += 1;
      maxConcurrentGets = Math.max(maxConcurrentGets, activeGets);
      try {
        await new Promise<void>((resolve) => setTimeout(resolve, 60));
        const left429 = blob429Left.get(blobId) ?? 0;
        if (left429 > 0) {
          blob429Left.set(blobId, left429 - 1);
          return new Response("rate limited", { status: 429, headers: { "Retry-After": "0" } });
        }
        const bytes = blobPayloads.get(blobId);
        return bytes ? new Response(bytes, { status: 200 }) : new Response("not found", { status: 404 });
      } finally {
        activeGets -= 1;
      }
    });
    vi.stubGlobal("fetch", fetchStub);

    const fileIds: string[] = [];
    for (let k = 0; k < 4; k++) {
      const fid = generateFileId();
      fileIds.push(fid);
      const plain = new Uint8Array(FILE_CHUNK_SIZE + 1024);
      plain.fill(0x20 + k);
      const sha = sha256BytesHex(plain);
      const fkey = new Uint8Array(32);
      fkey.fill(0x70 + k);
      const c0 = encryptFileChunkRaw({ fileKey: fkey, fileId: fid, idx: 0, totalChunks: 2, fileSha256: sha, plaintext: plain.slice(0, FILE_CHUNK_SIZE) });
      const c1 = encryptFileChunkRaw({ fileKey: fkey, fileId: fid, idx: 1, totalChunks: 2, fileSha256: sha, plaintext: plain.slice(FILE_CHUNK_SIZE) });
      const pgb1 = packEncryptedBlobContainer([
        { idx: 0, nonce: c0.nonce, ciphertext: c0.ciphertext },
        { idx: 1, nonce: c1.nonce, ciphertext: c1.ciphertext },
      ]);
      const blobId = `${k}`.repeat(32);
      blobPayloads.set(blobId, pgb1);
      if (k === 0) blob429Left.set(blobId, 1);

      const mJson = JSON.stringify({
        kind: "pigeon-file-manifest",
        v: 1,
        fileId: fid,
        name: `batch-${k}.bin`,
        mime: "application/octet-stream",
        size: plain.byteLength,
        chunkSize: FILE_CHUNK_SIZE,
        totalChunks: 2,
        sha256: sha,
        fileKeyB64: b64(fkey),
        blobBypass: { blobId, blobSha256: sha256BytesHex(pgb1), blobSize: pgb1.byteLength },
      });
      const enc = pgp.encodePgpContext({ text: mJson, from: bobFpr, roomId: dmRoomId, msgId: `I7_MAN_${k}`, recipients: [aliceFpr], ts: Date.now() + k });
      const ct = await pgp.encryptAndSignWithKey(enc, alicePub, bobKey.privateKey, pass);
      const blocks = splitMessage(ct, { chunkSize: 1200, msgId: `I7_MAN_${k}` }).map((b) => b.text);
      await act(async () => {
        ws2.emit({ type: "message", from: bobFpr, msg_id: `I7_MAN_${k}`, blocks, queue_id: 200 + k, queued_at: Date.now() });
      });
    }

    await waitFor(
      () => {
        for (const fid of fileIds) {
          const t = Object.values(store.fileTransfers).find((x) => x.fileId === fid);
          expect(t?.status).toBe("ready");
        }
      },
      { timeout: 10_000 },
    );
    expect(maxConcurrentGets).toBeLessThanOrEqual(2);
    expect(blob429Left.get("0".repeat(32))).toBe(0);

    // M-2: ServerModal never stamps Date.now() on mount when queue stats refresh fails; displays stale notice & original sample time
    const oldStatsTs = new Date("2026-01-01T08:15:30").getTime();
    const origDateNow = Date.now;
    Date.now = () => oldStatsTs;
    await act(async () => {
      ws2.emit({ type: "queue_stats_ok", count: 12, max_count: 2000, bytes: 2048, max_bytes: 67108864 });
    });
    Date.now = origDateNow;
    expect(store.relayQueueStatsUpdatedAt).toBe(oldStatsTs);

    const prevWs2Send = ws2.send.bind(ws2);
    ws2.send = (data: string) => {
      prevWs2Send(data);
      const frame = JSON.parse(data);
      if (frame.type === "queue_stats") {
        ws2.emit({ type: "error", code: "unknown_type", op: "queue_stats", req_id: frame.req_id, message: "unknown message type: queue_stats" });
      }
    };

    rerender(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
        <ServerModal onClose={() => {}} />
      </StoreProvider>,
    );
    await waitFor(
      () => {
        const cap = screen.getByTestId("relay-capacity-card").textContent ?? "";
        expect(cap).toContain("上次采样（陈旧）");
        expect(cap).toContain("08:15:30");
      },
      { timeout: 5000 },
    );
  }, 45000);

  it("Round-2 regressions (I-2, I-6, I-7, M-1): post-messageAdd lock guard + text sending convergence, manual disconnect preserves queued receipts, 1-chunk manifest-only guard, oversized PGB1 rejection + retry scheduler, and persisted cancelled attachment", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "r2-store-pass";
    await act(async () => {
      await store.createIdentity({ name: "Alice", email: "a@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const bobKey = await pgp.generateIdentity({ name: "Bob", email: "b@example.org", passphrase: pass });
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "Bob");
    });

    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      onSend?: (ws: FakeRelaySocket, frame: Record<string, unknown>) => void,
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: bobKey.publicKey, bundle: null });
        } else if (frame.type === "send") {
          onSend?.(ws, frame);
        }
      };
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR2",
          nonce: `nr2_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    // 1. I-2: Locking while messageAdd is returning MUST NOT emit WS send frame or mutate new session memory;
    //    and the interrupted plain-text "sending" row MUST converge to "failed" on next unlock!
    const ws1 = await connectRelaySession("wss://relay-r2.example", "tok_r2_1");
    let releaseMsgAdd!: () => void;
    const origMessageAdd = tauri.messageAdd;
    const msgAddSpy = vi.spyOn(tauri, "messageAdd").mockImplementationOnce(async (...args) => {
      const saved = await origMessageAdd(...args);
      await new Promise<void>((resolve) => {
        releaseMsgAdd = resolve;
      });
      return saved;
    });

    const sendTextPromise = store.sendMessage(bobContact, "interrupted-in-messageAdd").catch((e) => e);
    await waitFor(() => expect(typeof releaseMsgAdd).toBe("function"));
    // Lock right after DB insert committed, before persistOutgoing resumes!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    releaseMsgAdd();
    const sendTextErr = await sendTextPromise;
    expect(sendTextErr).toBeInstanceOf(Error);
    expect(ws1.sent.some((f) => f.type === "send")).toBe(false);
    expect(store.messages[String(bobContact.id)]).toBeUndefined();
    msgAddSpy.mockRestore();

    // Unlock again -> interrupted plain-text "sending" row MUST have converged to "failed"
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const convergedText = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body === "interrupted-in-messageAdd");
    expect(convergedText?.status).toBe("failed");

    // 2. I-6: Single-chunk direct send (totalChunks === 1 => 2 packets: manifest + chunk 0) queued ->
    //    manual disconnectRelay() -> reconnect same relay -> manifest-only delivered MUST keep queued, chunk 0 upgrades to sent!
    const singleChunkIds: string[] = [];
    await connectRelaySession("wss://relay-r2.example", "tok_r2_2", (ws, frame) => {
      singleChunkIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const smallPayload = new Uint8Array(1024);
    smallPayload.fill(0x41);
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "one-chunk.bin", type: "application/octet-stream", data: smallPayload });
    });
    expect(singleChunkIds).toHaveLength(2);
    const findOneChunk = () => (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("one-chunk.bin"));
    expect(findOneChunk()?.status).toBe("queued");

    // Manual disconnect MUST NOT wipe persisted or in-memory queued attachment trackers!
    act(() => store.disconnectRelay());
    await waitFor(() => expect(store.relayStatus).toBe("disconnected"));
    const ws3 = await connectRelaySession("wss://relay-r2.example", "tok_r2_3");
    const bobFpr = bobKey.fingerprint.toLowerCase();
    // Manifest delivered ONLY -> still queued (chunk 0 not delivered yet!)
    await act(async () => {
      ws3.emit({ type: "delivered", msg_id: singleChunkIds[0], to: bobFpr });
    });
    expect(findOneChunk()?.status).toBe("queued");
    // Chunk 0 delivered -> upgrades to sent!
    await act(async () => {
      ws3.emit({ type: "delivered", msg_id: singleChunkIds[1], to: bobFpr });
    });
    await waitFor(() => expect(findOneChunk()?.status).toBe("sent"));

    // 3. M-1: Cancel outgoing upload after bubble is created -> cancelled: true persists across lock/unlock & retryMessage rejects!
    const ws4 = await connectRelaySession("wss://relay-r2.example", "tok_r2_4", () => {
      // Hold ACK so upload stays in flight after bubble creation
    });
    void ws4;
    const cancelPayload = new Uint8Array(4096);
    cancelPayload.fill(0x7e);
    const sendCancelPromise = store
      .sendFile({ contact: bobContact }, { name: "cancel-persist.bin", type: "application/octet-stream", data: cancelPayload })
      .catch((e) => e);
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.body.includes("cancel-persist.bin"));
      expect(m).toBeTruthy();
    });
    const cancelMsg = (store.messages[String(bobContact.id)] ?? []).find((x) => x.body.includes("cancel-persist.bin"))!;
    const cancelAtt = parseAttachmentMessage(cancelMsg.body)!;
    act(() => store.cancelFileTransfer(cancelAtt.storageId ?? cancelAtt.fileId));
    await sendCancelPromise;
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.id === cancelMsg.id);
      expect(m?.status).toBe("failed");
      expect(parseAttachmentMessage(m!.body)?.cancelled).toBe(true);
    });
    // Lock & unlock -> persisted cancelled flag survives so dead Retry button stays hidden and retryMessage rejects!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const reloadedCancelMsg = (store.messages[String(bobContact.id)] ?? []).find((x) => x.id === cancelMsg.id)!;
    expect(parseAttachmentMessage(reloadedCancelMsg.body)?.cancelled).toBe(true);
    await expect(store.retryMessage(reloadedCancelMsg)).rejects.toThrow(/已取消/);

    // 4. I-7: Oversized > 64 MiB PGB1 blob is explicitly rejected without fetching (enforcing strict 64 MiB memory cap)
    const ws5 = await connectRelaySession("wss://relay-r2.example", "tok_r2_5");
    const fetchSpyOversize = vi.fn();
    vi.stubGlobal("fetch", fetchSpyOversize);
    const aliceFpr = store.identity!.fingerprint.toLowerCase();
    const dmRoomId = `relay-dm:${[aliceFpr, bobFpr].sort().join(":")}`;
    const bigFid = generateFileId();
    const bigManifestJson = JSON.stringify({
      kind: "pigeon-file-manifest",
      v: 1,
      fileId: bigFid,
      name: "too-big-70mb.bin",
      mime: "application/octet-stream",
      size: 70 * 1024 * 1024,
      chunkSize: FILE_CHUNK_SIZE,
      totalChunks: Math.ceil((70 * 1024 * 1024) / FILE_CHUNK_SIZE),
      sha256: "e".repeat(64),
      fileKeyB64: b64(new Uint8Array(32).fill(1)),
      blobBypass: { blobId: "d".repeat(32), blobSha256: "f".repeat(64), blobSize: 70 * 1024 * 1024 },
    });
    const encBig = pgp.encodePgpContext({ text: bigManifestJson, from: bobFpr, roomId: dmRoomId, msgId: "I7_BIG_70M", recipients: [aliceFpr], ts: Date.now() });
    const ctBig = await pgp.encryptAndSignWithKey(encBig, store.identity!.publicKey, bobKey.privateKey, pass);
    const bigBlocks = splitMessage(ctBig, { chunkSize: 1200, msgId: "I7_BIG_70M" }).map((b) => b.text);
    await act(async () => {
      ws5.emit({ type: "message", from: bobFpr, msg_id: "I7_BIG_70M", blocks: bigBlocks, queue_id: 901, queued_at: Date.now() });
    });
    await waitFor(() => {
      const t = Object.values(store.fileTransfers).find((x) => x.fileId === bigFid);
      expect(t?.status).toBe("error");
      expect(t?.canRetryDownload).toBe(false);
      expect(t?.error).toContain("64 MiB");
    });
    expect(fetchSpyOversize).not.toHaveBeenCalled();

    // 5. Round-3 & Round-4 I-6 (Snapshot B independently blocked + persisted payload verified + post-ACK immediate disconnect for BOTH chunked & PGB1 + continuous settingsSet failure -> reload safety):
    //    Hold BOTH Snapshot A AND Snapshot B in settingsSet("pendingAttachmentDeliveriesEnc") ->
    //    emit partial delivered (Snapshot B) + manual disconnect -> verify sendFile waits until Snapshot B commits AND DB only holds the remaining chunk ID!
    const postAckIds: string[] = [];
    const ws6 = await connectRelaySession("wss://relay-r3-i6.example", "tok_r3_6", (ws, frame) => {
      postAckIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let pendingDeliveriesWrites = 0;
    let releaseFirstPersist!: () => void;
    let releaseSecondPersist!: () => void;
    let firstPersistEntered = false;
    let secondPersistEntered = false;
    const origSettingsSet = tauri.settingsSet;
    const settingsSetSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") {
        pendingDeliveriesWrites += 1;
        if (pendingDeliveriesWrites === 1) {
          firstPersistEntered = true;
          await new Promise<void>((resolve) => {
            releaseFirstPersist = resolve;
          });
        } else if (pendingDeliveriesWrites === 2) {
          secondPersistEntered = true;
          await new Promise<void>((resolve) => {
            releaseSecondPersist = resolve;
          });
        }
      }
      return origSettingsSet(k, v, ep, tok);
    });

    let sendR3Resolved = false;
    const sendR3Promise = store
      .sendFile({ contact: bobContact }, { name: "post-ack-disconnect.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x55) })
      .then(() => {
        sendR3Resolved = true;
      });
    await waitFor(() => expect(firstPersistEntered).toBe(true));
    expect(postAckIds).toHaveLength(2);
    // While Snapshot A is held in settingsSet:
    // (a) emit manifest delivered (triggers Snapshot B while A is still pending!)
    // (b) manually disconnectRelay() before settingsSet finishes!
    await act(async () => {
      ws6.emit({ type: "delivered", msg_id: postAckIds[0], to: bobFpr });
      store.disconnectRelay();
    });
    expect(sendR3Resolved).toBe(false);
    // Release Snapshot A -> Snapshot B enters settingsSet and is ALSO blocked; sendFile MUST STILL NOT resolve yet!
    releaseFirstPersist();
    await waitFor(() => expect(secondPersistEntered).toBe(true));
    await new Promise((r) => setTimeout(r, 30));
    expect(sendR3Resolved).toBe(false);
    // Release Snapshot B -> now sendFile resolves AND decrypted DB payload MUST contain ONLY chunk 0 (postAckIds[1]), NOT delivered manifest (postAckIds[0])!
    releaseSecondPersist();
    await act(async () => {
      await sendR3Promise;
    });
    settingsSetSpy.mockRestore();
    expect(sendR3Resolved).toBe(true);
    expect(pendingDeliveriesWrites).toBe(2);
    const persistedRawB = mock.db.settings.get("pendingAttachmentDeliveriesEnc");
    expect(persistedRawB).toBeTruthy();
    const { decryptLocalStringWithSession } = await import("../lib/pqSession");
    const persistedJsonB = JSON.parse(
      await decryptLocalStringWithSession(null, persistedRawB!, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ remainingQueuedMsgIds: string[] }>;
    expect(persistedJsonB.some((r) => r.remainingQueuedMsgIds.length === 1 && r.remainingQueuedMsgIds[0] === postAckIds[1])).toBe(true);
    const postAckMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("post-ack-disconnect.bin"))!;
    expect(postAckMsg.status).toBe("queued");
    // Reconnect same relay and deliver final chunk -> upgrades cleanly to "sent"!
    const ws7 = await connectRelaySession("wss://relay-r3-i6.example", "tok_r3_7");
    await act(async () => {
      ws7.emit({ type: "delivered", msg_id: postAckIds[1], to: bobFpr });
    });
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.id === postAckMsg.id);
      expect(m?.status).toBe("sent");
    });

    // 5b. Round-4 I6-2: Immediate disconnect RIGHT AFTER final sent_ack (0ms, zero trailing 55ms sleep!) for BOTH PGB1 single-manifest AND chunked direct send
    await act(async () => {
      await store.setSetting("useRelayBlobBypass", true);
    });
    const fetchPgb1Upload = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const bodyBytes = ArrayBuffer.isView(init?.body)
        ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
        : init?.body
          ? new Uint8Array(init.body as ArrayBuffer)
          : new Uint8Array(0);
      return new Response(
        JSON.stringify({
          blob_id: "b".repeat(32),
          size: bodyBytes.byteLength,
          sha256: sha256BytesHex(bodyBytes),
          expires_at: Date.now() + 600000,
        }),
        {
          status: 201,
          headers: { "Content-Type": "application/json" },
        },
      );
    });
    vi.stubGlobal("fetch", fetchPgb1Upload);
    const pgb1MsgIds: string[] = [];
    await connectRelaySession("wss://relay-r4-imm.example", "tok_r4_imm_1", (ws, frame) => {
      pgb1MsgIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
      // Disconnect synchronously on the very next microtask right after final PGB1 manifest ACK!
      queueMicrotask(() => store.disconnectRelay());
    });
    const bigPgb1Data = new Uint8Array(FILE_CHUNK_SIZE + 8192).fill(0x2a);
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "pgb1-imm-disconnect.bin", type: "application/octet-stream", data: bigPgb1Data });
    });
    expect(pgb1MsgIds).toHaveLength(1);
    const pgb1ImmMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("pgb1-imm-disconnect.bin"))!;
    expect(pgb1ImmMsg.status).toBe("queued");

    // Same immediate disconnect right after final chunk sent_ack in chunked mode -> MUST settle as "queued", NOT "partial"!
    await act(async () => {
      await store.setSetting("useRelayBlobBypass", false);
    });
    const chunkImmIds: string[] = [];
    await connectRelaySession("wss://relay-r4-imm.example", "tok_r4_imm_2", (ws, frame) => {
      chunkImmIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
      if (chunkImmIds.length === 2) {
        queueMicrotask(() => store.disconnectRelay());
      }
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "chunk-imm-disconnect.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x2b) });
    });
    expect(chunkImmIds).toHaveLength(2);
    const chunkImmMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("chunk-imm-disconnect.bin"))!;
    expect(chunkImmMsg.status).toBe("queued");

    // 5c. Round-4 I6-1: Continuous settingsSet("pendingAttachmentDeliveriesEnc") failure MUST NOT prematurely write "queued" to SQLite;
    //     on reload before recovery it converges "sending" -> "failed" cleanly (never permanently orphaned in "queued"!)
    const failPersistIds: string[] = [];
    await connectRelaySession("wss://relay-r4-failp.example", "tok_r4_failp", (ws, frame) => {
      failPersistIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const failSettingsSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") {
        throw new Error("simulated sqlite busy");
      }
      return origSettingsSet(k, v, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "persist-fail-reload.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x3d) });
    });
    const failPersistMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("persist-fail-reload.bin"))!;
    // Because tracker persistence failed, DB row MUST NOT be falsely marked "queued"!
    expect(mock.db.messages.find((m) => m.id === failPersistMsg.id)?.status).toBe("sending");
    // Lock & unlock (simulating restart before persistence recovered) -> cleanly converges to "failed" rather than permanent stuck "queued"
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    failSettingsSpy.mockRestore();
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const reloadedFailPersist = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === failPersistMsg.id)!;
    expect(reloadedFailPersist.status).toBe("failed");

    // 6. Round-3 M-1: Session lock while cancel catch is awaiting messageUpdateBody MUST NOT mutate status after unlock!
    const ws8 = await connectRelaySession("wss://relay-r3-m1.example", "tok_r3_8", () => {
      // hold ACK
    });
    void ws8;
    let releaseCancelBodyWrite!: () => void;
    let cancelBodyWriteEntered = false;
    const origUpdateBody = tauri.messageUpdateBody;
    const updateBodySpy = vi.spyOn(tauri, "messageUpdateBody").mockImplementationOnce(async (id, body, ep) => {
      cancelBodyWriteEntered = true;
      await new Promise<void>((resolve) => {
        releaseCancelBodyWrite = resolve;
      });
      return origUpdateBody(id, body, ep);
    });
    const setStatusSpy = vi.spyOn(tauri, "messageSetStatus");
    const cancelRacePromise = store
      .sendFile({ contact: bobContact }, { name: "cancel-race-lock.bin", type: "application/octet-stream", data: new Uint8Array(2048).fill(0x66) })
      .catch((e) => e);
    await waitFor(() => {
      expect((store.messages[String(bobContact.id)] ?? []).some((x) => x.body.includes("cancel-race-lock.bin"))).toBe(true);
    });
    const cancelRaceMsg = (store.messages[String(bobContact.id)] ?? []).find((x) => x.body.includes("cancel-race-lock.bin"))!;
    const cancelRaceAtt = parseAttachmentMessage(cancelRaceMsg.body)!;
    act(() => store.cancelFileTransfer(cancelRaceAtt.storageId ?? cancelRaceAtt.fileId));
    await waitFor(() => expect(cancelBodyWriteEntered).toBe(true));
    setStatusSpy.mockClear();
    // Lock session BEFORE messageUpdateBody resolves!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    releaseCancelBodyWrite();
    await cancelRacePromise;
    // Stale catch handler MUST NOT call messageSetStatus after session lock!
    expect(setStatusSpy).not.toHaveBeenCalledWith(cancelRaceMsg.id, "failed", expect.anything(), expect.anything());
    updateBodySpy.mockRestore();
    setStatusSpy.mockRestore();

    // 7. Round-5 Important 1, 2 & 3 regressions:
    //    Re-unlock for streaming retry post-ACK verify failure/lock/delivered-during-assemble AND queued partial-receipt settingsSet failure + reload!
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // 7a. Round-5 Important 3: After queued attachment persisted, partial delivered (manifest) hits settingsSet failure ->
    //     fallback pendingReceiptIds persists on message body -> lock/unlock -> delivering chunk 0 ONLY upgrades parent cleanly to "sent"!
    const r5PartIds: string[] = [];
    const wsR5a = await connectRelaySession("wss://relay-r5-part.example", "tok_r5_a", (ws, frame) => {
      r5PartIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r5-partial-fail.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x71) });
    });
    expect(r5PartIds).toHaveLength(2);
    const r5PartMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r5-partial-fail.bin"))!;
    expect(r5PartMsg.status).toBe("queued");

    // Fail pendingAttachmentDeliveriesEnc writes while manifest delivered arrives!
    const failDeltaSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") throw new Error("sqlite busy on delta");
      return origSettingsSet(k, v, ep, tok);
    });
    await act(async () => {
      wsR5a.emit({ type: "delivered", msg_id: r5PartIds[0], to: bobFpr });
    });
    // Wait for fallback pendingReceiptIds to persist on parent message body
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.id === r5PartMsg.id);
      const parsed = m ? parseAttachmentMessage(m.body) : null;
      expect(parsed?.pendingReceiptIds).toEqual([r5PartIds[1]]);
    });
    // Lock & unlock BEFORE settingsSet recovers -> prepareUnlockedWorkspace reconciles stale snapshot with pendingReceiptIds!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    failDeltaSpy.mockRestore();
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const wsR5b = await connectRelaySession("wss://relay-r5-part.example", "tok_r5_b");
    // Deliver ONLY chunk 0 (manifest was already consumed before reload!) -> MUST immediately upgrade to "sent"!
    await act(async () => {
      wsR5b.emit({ type: "delivered", msg_id: r5PartIds[1], to: bobFpr });
    });
    await waitFor(() => {
      const m = (store.messages[String(bobContact.id)] ?? []).find((x) => x.id === r5PartMsg.id);
      expect(m?.status).toBe("sent");
    });

    // 7b. Round-5 Important 1 (streaming retry post-ACK attachmentAssemble failure & lock mid-verify),
    //     Important 2 (all delivered during paused streaming attachmentAssemble), & Minor 1 (deferred messageSetStatus failure retries before dropping):
    // First create a failed outgoing attachment WITH a verified local copy (by rejecting manifest send with non-retryable error)
    await connectRelaySession("wss://relay-r5-stream.example", "tok_r5_s1", (ws, frame) => {
      ws.emit({ type: "error", code: "forbidden", op: "send", msg_id: frame.msg_id, message: "blocked" });
    });
    await expect(
      store.sendFile({ contact: bobContact }, { name: "r5-stream-retry.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x72) }),
    ).rejects.toThrow();
    await waitFor(() => {
      expect(
        (store.messages[String(bobContact.id)] ?? []).some(
          (m) => m.body.includes("r5-stream-retry.bin") && m.status === "failed",
        ),
      ).toBe(true);
    });
    const origFailedAttMsg = (store.messages[String(bobContact.id)] ?? []).find(
      (m) => m.body.includes("r5-stream-retry.bin") && m.status === "failed",
    )!;
    const origFailedSid = parseAttachmentMessage(origFailedAttMsg.body)!.storageId!;
    expect((await tauri.attachmentInfo(origFailedSid)).exists).toBe(true);

    // 7b-i: Streaming retry where attachmentAssemble rejects -> new message settles to "queued" (NOT "sending"),
    //       AND original failed message + its ONLY verified copy origFailedSid MUST NOT be deleted!
    const retryIds1: string[] = [];
    await connectRelaySession("wss://relay-r5-stream.example", "tok_r5_s2", (ws, frame) => {
      retryIds1.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const origAssemble = tauri.attachmentAssemble;
    const assembleFailSpy = vi.spyOn(tauri, "attachmentAssemble").mockRejectedValueOnce(new Error("assemble io error"));
    await act(async () => {
      await store.retryMessage(origFailedAttMsg);
    });
    assembleFailSpy.mockRestore();
    expect(retryIds1).toHaveLength(2);
    // Original failed message and verified local copy MUST both still exist!
    expect((store.messages[String(bobContact.id)] ?? []).some((m) => m.id === origFailedAttMsg.id)).toBe(true);
    expect((await tauri.attachmentInfo(origFailedSid)).exists).toBe(true);
    const newQueuedRetry1 = (store.messages[String(bobContact.id)] ?? []).find(
      (m) => m.body.includes("r5-stream-retry.bin") && m.id !== origFailedAttMsg.id,
    )!;
    expect(newQueuedRetry1.status).toBe("queued");

    // 7b-ii: Streaming retry where session locks MID-attachmentAssemble ->
    //        MUST NOT call messageDelete(origFailedAttMsg.id) or attachmentDelete(origFailedSid) after lock!
    const retryIdsLock: string[] = [];
    await connectRelaySession("wss://relay-r5-stream.example", "tok_r5_lock", (ws, frame) => {
      retryIdsLock.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let releaseLockAssemble!: () => void;
    let lockAssemblePaused = false;
    const lockAssembleSpy = vi.spyOn(tauri, "attachmentAssemble").mockImplementationOnce(async (...args) => {
      lockAssemblePaused = true;
      await new Promise<void>((resolve) => {
        releaseLockAssemble = resolve;
      });
      return origAssemble(...args);
    });
    const msgDelSpy = vi.spyOn(tauri, "messageDelete");
    const attDelSpy = vi.spyOn(tauri, "attachmentDelete");
    const retryLockPromise = store.retryMessage(origFailedAttMsg);
    await waitFor(() => expect(lockAssemblePaused).toBe(true));
    expect(retryIdsLock).toHaveLength(2);
    msgDelSpy.mockClear();
    attDelSpy.mockClear();
    // Lock BEFORE attachmentAssemble resolves!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    releaseLockAssemble();
    await retryLockPromise;
    expect(msgDelSpy).not.toHaveBeenCalledWith(origFailedAttMsg.id, expect.anything(), expect.anything());
    expect(attDelSpy).not.toHaveBeenCalledWith(origFailedSid, expect.anything(), expect.anything());
    lockAssembleSpy.mockRestore();
    msgDelSpy.mockRestore();
    attDelSpy.mockRestore();

    // Unlock and confirm original failed message + verified copy are STILL intact!
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((store.messages[String(bobContact.id)] ?? []).some((m) => m.id === origFailedAttMsg.id)).toBe(true);
    expect((await tauri.attachmentInfo(origFailedSid)).exists).toBe(true);

    // 7b-iii: Streaming retry where attachmentAssemble pauses while ALL delivered receipts arrive ->
    //         releasing attachmentAssemble MUST keep new message "sent" (NEVER downgrade back to "queued") in memory, DB, and after reload!
    const retryIds2: string[] = [];
    const wsR5s3 = await connectRelaySession("wss://relay-r5-stream.example", "tok_r5_s3", (ws, frame) => {
      retryIds2.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let releaseAssemblePause!: () => void;
    let assemblePaused = false;
    const assemblePauseSpy = vi.spyOn(tauri, "attachmentAssemble").mockImplementationOnce(async (...args) => {
      assemblePaused = true;
      await new Promise<void>((resolve) => {
        releaseAssemblePause = resolve;
      });
      return origAssemble(...args);
    });
    const retry2Promise = store.retryMessage(origFailedAttMsg);
    await waitFor(() => expect(assemblePaused).toBe(true));
    expect(retryIds2).toHaveLength(2);
    // Emit ALL delivered receipts while attachmentAssemble is paused!
    await act(async () => {
      wsR5s3.emit({ type: "delivered", msg_id: retryIds2[0], to: bobFpr });
      wsR5s3.emit({ type: "delivered", msg_id: retryIds2[1], to: bobFpr });
    });
    releaseAssemblePause();
    await act(async () => {
      await retry2Promise;
    });
    assemblePauseSpy.mockRestore();
    const settledRetry2 = (store.messages[String(bobContact.id)] ?? []).find(
      (m) => m.body.includes("r5-stream-retry.bin") && m.id !== origFailedAttMsg.id && m.id !== newQueuedRetry1.id && m.status === "sent",
    )!;
    expect(settledRetry2).toBeTruthy();
    expect(settledRetry2.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === settledRetry2.id)?.status).toBe("sent");
    // Reload -> MUST remain "sent"!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === settledRetry2.id)?.status).toBe("sent");

    // 7c. Round-5 Minor 1: Single messageSetStatus("queued") write failure MUST keep UI/DB consistent (not prematurely claim "queued")
    //     and retry automatically until SQLite commits "queued"!
    await connectRelaySession("wss://relay-r5-minor1.example", "tok_r5_m1", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const origSetStatus = tauri.messageSetStatus;
    let queuedWriteFails = 0;
    const flakyStatusSpy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (st === "queued" && queuedWriteFails === 0) {
        queuedWriteFails += 1;
        throw new Error("transient sqlite busy on queued status");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r5-minor1-retry.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x73) });
    });
    expect(queuedWriteFails).toBe(1);
    const minor1MsgInit = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r5-minor1-retry.bin"))!;
    // Immediately after the single DB failure, UI MUST still reflect DB ("sending", NOT fake "queued")
    expect(minor1MsgInit.status).toBe("sending");
    expect(mock.db.messages.find((m) => m.id === minor1MsgInit.id)?.status).toBe("sending");
    // Background 200ms retry commits "queued" to BOTH SQLite and UI!
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === minor1MsgInit.id)?.status).toBe("queued");
        expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === minor1MsgInit.id)?.status).toBe("queued");
      },
      { timeout: 3000 },
    );
    flakyStatusSpy.mockRestore();
  }, 60000);

  it("Round-6 regressions (Important A/B & Minor 1/2): dual-attachment sent-fail interleave, queued-fail + partial-receipt fallback gate, unlock sent-fail retry, and monotonic storage status", async () => {
    vi.stubGlobal("WebSocket", FakeRelaySocket as unknown as typeof WebSocket);
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "Round6-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR6", email: "ar6@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const bobKey = await pgp.generateIdentity({ name: "BobR6", email: "br6@example.org", passphrase: pass });
    const bobFpr = bobKey.fingerprint.toLowerCase();
    const keyLookupMap = new Map<string, string>([[bobFpr, bobKey.publicKey]]);
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "BobR6");
    });

    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      onSend?: (ws: FakeRelaySocket, frame: Record<string, unknown>) => void,
      extraAuthOk?: Record<string, unknown>,
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? bobKey.publicKey, bundle: null });
        } else if (frame.type === "send") {
          onSend?.(ws, frame);
        }
      };
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR6",
          nonce: `nr6_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const origSettingsSet = tauri.settingsSet;
    const origSetStatus = tauri.messageSetStatus;
    const origUpdateBody = tauri.messageUpdateBody;

    // 8a. Round-6 Important A: Dual-attachment A & B queued -> A receives all delivered while messageSetStatus(A, "sent") FAILS ->
    //     B receives partial delivered triggering full snapshot rewrite -> lock BEFORE A recovers -> unlock MUST converge A to "sent"!
    const sentIdsA: string[] = [];
    const sentIdsB: string[] = [];
    let currentBucket: string[] = sentIdsA;
    const ws8a = await connectRelaySession("wss://relay-r6-8a.example", "tok_r6_8a", (ws, frame) => {
      currentBucket.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r6-interleave-A.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x81) });
    });
    currentBucket = sentIdsB;
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r6-interleave-B.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x82) });
    });
    expect(sentIdsA).toHaveLength(2);
    expect(sentIdsB).toHaveLength(2);
    const msgA = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r6-interleave-A.bin"))!;
    const msgB = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r6-interleave-B.bin"))!;
    expect(msgA.status).toBe("queued");
    expect(msgB.status).toBe("queued");

    // Fail messageSetStatus(msgA.id, "sent") continuously while A finishes delivered
    const failSentASpy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (id === msgA.id && st === "sent") throw new Error("sqlite busy on A sent");
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      ws8a.emit({ type: "delivered", msg_id: sentIdsA[0], to: bobFpr });
      ws8a.emit({ type: "delivered", msg_id: sentIdsA[1], to: bobFpr });
    });
    // Wait until fallback pendingReceiptIds: [] persisted on A AND B receives a partial delivered (rewriting full snapshot!)
    await waitFor(() => {
      const liveA = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgA.id);
      expect(liveA ? parseAttachmentMessage(liveA.body)?.pendingReceiptIds : undefined).toEqual([]);
    });
    await act(async () => {
      ws8a.emit({ type: "delivered", msg_id: sentIdsB[0], to: bobFpr });
    });
    await new Promise((r) => setTimeout(r, 40));
    // Lock BEFORE A's sent retry recovers
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    failSentASpy.mockRestore();

    // 8c (combined right on unlock!): Fail messageSetStatus(msgA.id, "sent") ONCE during unlock ->
    //     immediately after unlock A MUST remain "queued" (not fake "sent"), then auto-retry commits "sent" to BOTH DB and UI!
    let unlockSentAFails = 0;
    const flakyUnlockSentSpy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (id === msgA.id && st === "sent" && unlockSentAFails === 0) {
        unlockSentAFails += 1;
        throw new Error("transient sqlite busy during unlock convergence");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(unlockSentAFails).toBe(1);
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgA.id)?.status).toBe("queued");
    expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("queued");
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgA.id)?.status).toBe("sent");
        expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgA.id)?.status).toBe("sent");
      },
      { timeout: 3000 },
    );
    flakyUnlockSentSpy.mockRestore();

    // Also verify independent Pass-2 scan: even if pendingAttachmentDeliveriesEnc is absent/wiped while a queued message has pendingReceiptIds: [], unlock STILL converges it!
    const pass2Ids: string[] = [];
    const wsPass2 = await connectRelaySession("wss://relay-r6-p2.example", "tok_r6_p2", (ws, frame) => {
      pass2Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r6-pass2-empty.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x83) });
    });
    const msgP2 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r6-pass2-empty.bin"))!;
    const failP2SentSpy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (id === msgP2.id && st === "sent") throw new Error("sqlite busy on P2 sent");
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      wsPass2.emit({ type: "delivered", msg_id: pass2Ids[0], to: bobFpr });
      wsPass2.emit({ type: "delivered", msg_id: pass2Ids[1], to: bobFpr });
    });
    await waitFor(() => {
      const liveP2 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgP2.id);
      expect(liveP2 ? parseAttachmentMessage(liveP2.body)?.pendingReceiptIds : undefined).toEqual([]);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    failP2SentSpy.mockRestore();
    // Wipe main tracker snapshot completely to prove Pass-2 independent scan converges msgP2 on its own!
    mock.db.settings.delete("pendingAttachmentDeliveriesEnc");
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgP2.id)?.status).toBe("sent");
    expect(mock.db.messages.find((m) => m.id === msgP2.id)?.status).toBe("sent");

    // 8b. Round-6 Important B (combined 7c + 7a):
    //     Part 1: queued status write fails ONCE -> before 200ms retry, manifest delivered arrives while settingsSet FAILS ->
    //             fallback writes pendingReceiptIds: [chunk0] onto sending message -> queued commits -> lock/unlock -> ONLY chunk0 upgrades to "sent"!
    const cIds: string[] = [];
    const ws8b = await connectRelaySession("wss://relay-r6-8b.example", "tok_r6_8b", (ws, frame) => {
      cIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let failQueuedOnceC = 0;
    const queuedOnceSpy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (st === "queued" && failQueuedOnceC === 0) {
        failQueuedOnceC += 1;
        throw new Error("transient sqlite busy on C queued");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r6-combo-C.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x84) });
    });
    queuedOnceSpy.mockRestore();
    expect(failQueuedOnceC).toBe(1);
    const msgC = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r6-combo-C.bin"))!;
    expect(msgC.status).toBe("sending");

    // Now block settingsSet("pendingAttachmentDeliveriesEnc") and emit manifest delivered BEFORE 200ms retry!
    const blockSettingsC = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") throw new Error("sqlite busy on C delta");
      return origSettingsSet(k, v, ep, tok);
    });
    await act(async () => {
      ws8b.emit({ type: "delivered", msg_id: cIds[0], to: bobFpr });
    });
    // Fallback writes [cIds[1]] and immediately unlocks queued status commit!
    await waitFor(
      () => {
        const liveC = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgC.id);
        expect(liveC?.status).toBe("queued");
        expect(liveC ? parseAttachmentMessage(liveC.body)?.pendingReceiptIds : undefined).toEqual([cIds[1]]);
      },
      { timeout: 3000 },
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    blockSettingsC.mockRestore();
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const ws8b2 = await connectRelaySession("wss://relay-r6-8b.example", "tok_r6_8b_2");
    await act(async () => {
      ws8b2.emit({ type: "delivered", msg_id: cIds[1], to: bobFpr });
    });
    await waitFor(() => {
      expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgC.id)?.status).toBe("sent");
    });

    //     Part 2: If BOTH settingsSet AND messageUpdateBody fail on manifest delivered after initial queued write failure,
    //             deferred retry MUST NOT write stale "queued" (must remain "sending" in DB)!
    const c2Ids: string[] = [];
    const ws8b3 = await connectRelaySession("wss://relay-r6-8b2.example", "tok_r6_8b3", (ws, frame) => {
      c2Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let failQueuedOnceC2 = 0;
    const queuedOnceSpy2 = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (st === "queued" && failQueuedOnceC2 === 0) {
        failQueuedOnceC2 += 1;
        throw new Error("transient sqlite busy on C2 queued");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r6-combo-C2.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x85) });
    });
    queuedOnceSpy2.mockRestore();
    const msgC2 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r6-combo-C2.bin"))!;
    expect(msgC2.status).toBe("sending");
    const blockSettingsC2 = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") throw new Error("sqlite busy on C2 delta");
      return origSettingsSet(k, v, ep, tok);
    });
    const blockBodyC2 = vi.spyOn(tauri, "messageUpdateBody").mockImplementation(async (id, body, ep) => {
      if (id === msgC2.id) throw new Error("sqlite busy on C2 body fallback");
      return origUpdateBody(id, body, ep);
    });
    await act(async () => {
      ws8b3.emit({ type: "delivered", msg_id: c2Ids[0], to: bobFpr });
    });
    await new Promise((r) => setTimeout(r, 350));
    // Neither main snapshot nor fallback persisted the delta -> MUST NOT commit stale "queued"!
    expect(mock.db.messages.find((m) => m.id === msgC2.id)?.status).toBe("sending");
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgC2.id)?.status).toBe("sending");
    blockSettingsC2.mockRestore();
    blockBodyC2.mockRestore();

    // 8d. Round-6/7 Minor 2: Storage-layer monotonic status guard blocks downgrading outgoing "read" -> "sent" or "local"
    await tauri.messageSetStatus(msgC.id, "read");
    expect(mock.db.messages.find((m) => m.id === msgC.id)?.status).toBe("read");
    await tauri.messageSetStatus(msgC.id, "sent");
    await tauri.messageSetStatus(msgC.id, "local");
    expect(mock.db.messages.find((m) => m.id === msgC.id)?.status).toBe("read");

    // 9a. Round-7 Important A: sending parent (queued write failed) receives ALL delivered while sent write ALSO fails ->
    //     lock/unlock MUST converge to "sent" (NEVER overwrite to "failed"), including when unlock's first sent write fails transiently!
    const s1Ids: string[] = [];
    const ws9a = await connectRelaySession("wss://relay-r7-9a.example", "tok_r7_9a", (ws, frame) => {
      s1Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const blockAllStatus9a = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (st === "queued" || st === "sent") throw new Error("sqlite busy on 9a status");
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r7-sending-complete.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x91) });
    });
    const msgS1 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r7-sending-complete.bin"))!;
    expect(msgS1.status).toBe("sending");
    expect(mock.db.messages.find((m) => m.id === msgS1.id)?.status).toBe("sending");
    // Emit ALL delivered while BOTH queued and sent DB writes fail!
    await act(async () => {
      ws9a.emit({ type: "delivered", msg_id: s1Ids[0], to: bobFpr });
      ws9a.emit({ type: "delivered", msg_id: s1Ids[1], to: bobFpr });
    });
    await waitFor(() => {
      const liveS1 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgS1.id);
      expect(liveS1 ? parseAttachmentMessage(liveS1.body)?.pendingReceiptIds : undefined).toEqual([]);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    blockAllStatus9a.mockRestore();

    // Fail sent write throughout unlock -> MUST stay "sending" (NOT "failed" or fake "sent"), then retry to "sent" once unblocked!
    let unlockS1SentFails = 0;
    let blockUnlockSentS1 = true;
    const flakyUnlockS1 = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (id === msgS1.id && st === "sent" && blockUnlockSentS1) {
        unlockS1SentFails += 1;
        throw new Error("transient unlock sent busy on S1");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(unlockS1SentFails).toBeGreaterThanOrEqual(1);
    expect(mock.db.messages.find((m) => m.id === msgS1.id)?.status).toBe("sending");
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgS1.id)?.status).toBe("sending");
    blockUnlockSentS1 = false;
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgS1.id)?.status).toBe("sent");
        expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgS1.id)?.status).toBe("sent");
      },
      { timeout: 3000 },
    );
    flakyUnlockS1.mockRestore();

    // 9b. Round-7 Important B: VERY FIRST main snapshot fails continuously -> manifest delivered writes [chunk0] to body ->
    //     MUST NOT release "queued" because baseTrackerPersisted === false (stays "sending" and converges cleanly to "failed" on reload!)
    const f1Ids: string[] = [];
    const ws9b = await connectRelaySession("wss://relay-r7-9b.example", "tok_r7_9b", (ws, frame) => {
      f1Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const blockFirstSnap9b = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc") throw new Error("sqlite busy from first snapshot");
      return origSettingsSet(k, v, ep, tok);
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r7-first-snap-fail.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x92) });
    });
    const msgF1 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r7-first-snap-fail.bin"))!;
    expect(msgF1.status).toBe("sending");
    // Emit partial manifest delivered while settingsSet is STILL down -> body writes [f1Ids[1]], but baseTrackerPersisted is STILL false!
    await act(async () => {
      ws9b.emit({ type: "delivered", msg_id: f1Ids[0], to: bobFpr });
    });
    await waitFor(() => {
      const liveF1 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgF1.id);
      expect(liveF1 ? parseAttachmentMessage(liveF1.body)?.pendingReceiptIds : undefined).toEqual([f1Ids[1]]);
    });
    await new Promise((r) => setTimeout(r, 350));
    // MUST remain "sending" (NEVER commit unroutable "queued" without baseTrackerPersisted!)
    expect(mock.db.messages.find((m) => m.id === msgF1.id)?.status).toBe("sending");
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgF1.id)?.status).toBe("sending");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    blockFirstSnap9b.mockRestore();
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(mock.db.messages.find((m) => m.id === msgF1.id)?.status).toBe("failed");

    // 9c. Round-8 Minor 1 / Minor 4 residual: REAL 500-entry capacity eviction while E1's partial-receipt persist is paused & fails ->
    //     E1 MUST genuinely leave pendingAttachmentDeliveriesEnc, non-forced fallback MUST abort (0 messageUpdateBody calls, NEVER pendingReceiptIds: []),
    //     and after reload E1 MUST remain "queued" (NEVER falsely "sent")!
    const e1Ids: string[] = [];
    const ws9c = await connectRelaySession("wss://relay-r8-9c.example", "tok_r8_9c", (ws, frame) => {
      e1Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    await act(async () => {
      await store.sendFile({ contact: bobContact }, { name: "r8-evict-partial.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x93) });
    });
    const msgE1 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r8-evict-partial.bin"))!;
    const e1Sid = parseAttachmentMessage(msgE1.body)!.storageId!;
    expect(msgE1.status).toBe("queued");

    // Pre-seed 499 additional settled queued entries right after E1 so pendingAttachmentDeliveryRef hits exact 500-entry cap on unlock (E1 = oldest at index 0)
    const rawEncNow = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const decryptedArr = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawEncNow, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<Record<string, unknown>>;
    const e1Entry = decryptedArr.find((x) => x.sid === e1Sid)!;
    expect(e1Entry).toBeTruthy();
    const e1CreatedAt = Number(e1Entry.createdAt ?? Date.now());
    const padded500: Array<Record<string, unknown>> = [e1Entry];
    const encE1Body = mock.db.messages.find((m) => m.id === msgE1.id)!.body;
    const baseMsgId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1000;
    const dummyPadIds: number[] = [];
    for (let i = 0; i < 499; i += 1) {
      const dummyId = baseMsgId + i;
      dummyPadIds.push(dummyId);
      const padTs = e1CreatedAt + 1 + i;
      mock.db.messages.push({
        id: dummyId,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: encE1Body,
        msgId: `pad_man_${i}`,
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: null,
        channel: "relay",
        createdAt: padTs,
      });
      padded500.push({
        sid: `pad_sid_${i}`,
        targetKey: String(bobContact.id),
        msgRecordId: dummyId,
        manifestMsgId: `pad_man_${i}`,
        relayUrl: "wss://relay-r8-9c.example",
        deliveryMode: "chunked",
        multiPacket: true,
        remainingQueuedMsgIds: [`pad_chk_${i}`],
        createdAt: padTs,
      });
    }
    const enc500 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(padded500), "pending-att-delivery");
    mock.db.settings.set("pendingAttachmentDeliveriesEnc", enc500);

    // Lock & unlock so all 500 records hydrate into pendingAttachmentDeliveryRef with E1 as oldest evictable entry
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // Round-9 Minor 2: Hold the 501st file's manifest ACK so 501st registers & evicts E1 immediately
    // WITHOUT bumping pendingAttachmentPersistSeqRef until E1's same-seq flush completes both failed attempts and enters enqueueFallbackReceiptWrite!
    let held501ManifestAck: (() => void) | null = null;
    const ws9c2 = await connectRelaySession("wss://relay-r8-9c.example", "tok_r8_9c_2", (ws, frame) => {
      if (!held501ManifestAck) {
        held501ManifestAck = () => ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
        return;
      }
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });

    let releaseE1SnapFail!: () => void;
    let e1SnapPaused = false;
    let failCount9c = 0;
    let blockSettings9c = true;
    const pauseE1SnapSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc" && blockSettings9c) {
        failCount9c += 1;
        if (!e1SnapPaused) {
          e1SnapPaused = true;
          await new Promise<void>((resolve) => {
            releaseE1SnapFail = resolve;
          });
        }
        throw new Error("sqlite busy on E1 partial delta");
      }
      return origSettingsSet(k, v, ep, tok);
    });
    const updateBodySpy9c = vi.spyOn(tauri, "messageUpdateBody");
    updateBodySpy9c.mockClear();

    await act(async () => {
      ws9c2.emit({ type: "delivered", msg_id: e1Ids[0], to: bobFpr });
    });
    await waitFor(() => expect(e1SnapPaused).toBe(true));

    // Send 501st real attachment -> registers manifest tracker & genuinely evicts E1 BEFORE its manifest ACK resolves!
    const send501Promise = store.sendFile(
      { contact: bobContact },
      { name: "r8-evictor-501.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x94) },
    );
    await waitFor(() => expect(held501ManifestAck).not.toBeNull());
    // Release E1's paused flush while 501st is STILL awaiting manifest ACK -> E1 fails BOTH same-seq attempts & enters enqueueFallbackReceiptWrite!
    releaseE1SnapFail();
    await waitFor(() => expect(failCount9c).toBeGreaterThanOrEqual(2));
    await new Promise((r) => setTimeout(r, 40));
    // Now unblock settingsSet & release 501st manifest ACK so 501st completes and writes its snapshot without E1
    blockSettings9c = false;
    held501ManifestAck!();
    await act(async () => {
      await send501Promise;
    });
    pauseE1SnapSpy.mockRestore();

    // Verify E1 ACTUALLY left pendingAttachmentDeliveriesEnc (genuine 500-entry eviction)
    const rawAfter501 = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const arrAfter501 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawAfter501, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ sid: string }>;
    expect(arrAfter501.some((x) => x.sid === e1Sid)).toBe(false);
    // Non-forced fallback MUST have aborted: ZERO messageUpdateBody calls for msgE1 and NO pendingReceiptIds: []!
    expect(updateBodySpy9c).not.toHaveBeenCalledWith(msgE1.id, expect.anything(), expect.anything());
    updateBodySpy9c.mockRestore();
    const liveE1After = (store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgE1.id)!;
    expect(parseAttachmentMessage(liveE1After.body)!.pendingReceiptIds).toBeUndefined();
    // Lock & unlock -> E1 MUST remain "queued" (NEVER falsely "sent")!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgE1.id)?.status).toBe("queued");
    // Clean up synthetic pad rows before 9d
    const padIdSet = new Set(dummyPadIds);
    mock.db.messages = mock.db.messages.filter((m) => !padIdSet.has(m.id));

    // 9d. Round-8 Important: 499 completedAwaitingSentCommit entries + concurrent A paused encrypting snapshot + B entering ->
    //     B MUST NOT evict finalizing A, and BOTH A & B MUST persist into pendingAttachmentDeliveriesEnc before settling "queued"!
    const comp499: Array<Record<string, unknown>> = [];
    const compMsgIds: number[] = [];
    const baseCompId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 2000;
    for (let i = 0; i < 499; i += 1) {
      const cid = baseCompId + i;
      compMsgIds.push(cid);
      mock.db.messages.push({
        id: cid,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: encE1Body,
        msgId: `comp_man_${i}`,
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: null,
        channel: "relay",
        createdAt: Date.now() - 5000 + i,
      });
      comp499.push({
        sid: `comp_sid_${i}`,
        targetKey: String(bobContact.id),
        msgRecordId: cid,
        manifestMsgId: `comp_man_${i}`,
        relayUrl: "wss://relay-r8-9d.example",
        deliveryMode: "chunked",
        multiPacket: true,
        completedAwaitingSentCommit: true,
        remainingQueuedMsgIds: [],
        createdAt: Date.now() - 5000 + i,
      });
    }
    const encComp499 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(comp499), "pending-att-delivery");
    mock.db.settings.set("pendingAttachmentDeliveriesEnc", encComp499);
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    const compIdSet = new Set(compMsgIds);
    // Keep all 499 completedAwaitingSentCommit entries pending during unlock & during concurrent A+B sends
    const blockComp499Sent = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (compIdSet.has(id) && st === "sent") throw new Error("hold 499 completed entries");
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    let bFramesAfterPause = 0;
    let encAPaused = false;
    await connectRelaySession("wss://relay-r8-9d.example", "tok_r8_9d", (ws, frame) => {
      if (encAPaused) bFramesAfterPause += 1;
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });

    // Pause A's first pending-att-delivery encryption while B completes ALL ACKs & queues a newer snapshot!
    const origEncLocal = pqSession.encryptLocalStringWithSession;
    let releaseEncA!: () => void;
    const pauseEncSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, ctx) => {
      if (ctx === "pending-att-delivery" && !encAPaused) {
        encAPaused = true;
        await new Promise<void>((resolve) => {
          releaseEncA = resolve;
        });
      }
      return origEncLocal(h, plain, ctx);
    });
    const orderLog9d: string[] = [];
    const orderSettingsSpy9d = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      const res = await origSettingsSet(k, v, ep, tok);
      if (k === "pendingAttachmentDeliveriesEnc") orderLog9d.push("snap_committed");
      return res;
    });
    const orderStatusSpy9d = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (compIdSet.has(id) && st === "sent") throw new Error("hold 499 completed entries");
      if (st === "queued") orderLog9d.push(`queued:${id}`);
      return origSetStatus(id, st, ep, tok);
    });
    const sendAPromise = store.sendFile(
      { contact: bobContact },
      { name: "r8-cap-race-A.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x95) },
    );
    await waitFor(() => expect(encAPaused).toBe(true));
    // While A is paused encrypting snapshot #1 (finalizing: true), start B (501st entry!) and wait deterministically for B's final chunk ACK!
    const sendBPromise = store.sendFile(
      { contact: bobContact },
      { name: "r8-cap-race-B.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x96) },
    );
    await waitFor(() => expect(bFramesAfterPause).toBeGreaterThanOrEqual(2));
    // Drain microtasks so B calls persistPendingAttachmentDeliveries & bumps pendingAttachmentPersistSeqRef BEFORE releasing A!
    await new Promise((r) => setTimeout(r, 20));
    releaseEncA();
    const [resA, resB] = await act(async () => Promise.all([sendAPromise, sendBPromise]));
    pauseEncSpy.mockRestore();
    orderSettingsSpy9d.mockRestore();
    orderStatusSpy9d.mockRestore();

    // Verify snapshot committed STRICTLY BEFORE either A or B wrote "queued"!
    const firstSnapIdx = orderLog9d.indexOf("snap_committed");
    const firstQueuedIdx = orderLog9d.findIndex((e) => e.startsWith("queued:"));
    expect(firstSnapIdx).toBeGreaterThanOrEqual(0);
    expect(firstQueuedIdx).toBeGreaterThan(firstSnapIdx);

    // BOTH A and B MUST remain in pendingAttachmentDeliveriesEnc AND settle to "queued"!
    const rawAfterAB = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const arrAfterAB = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawAfterAB, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ sid: string }>;
    expect(arrAfterAB.some((x) => x.sid === resA.storageId)).toBe(true);
    expect(arrAfterAB.some((x) => x.sid === resB.storageId)).toBe(true);
    const msgRaceA = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r8-cap-race-A.bin"))!;
    const msgRaceB = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r8-cap-race-B.bin"))!;
    expect(msgRaceA.status).toBe("queued");
    expect(msgRaceB.status).toBe("queued");
    expect(mock.db.messages.find((m) => m.id === msgRaceA.id)?.status).toBe("queued");
    expect(mock.db.messages.find((m) => m.id === msgRaceB.id)?.status).toBe("queued");
    blockComp499Sent.mockRestore();
    mock.db.messages = mock.db.messages.filter((m) => !compIdSet.has(m.id));
    mock.db.settings.delete("pendingAttachmentDeliveriesEnc");

    // 9e. Round-8 Minor 2: Unlock sending->failed write failure MUST keep UI aligned with DB ("sending", NOT fake "failed")
    //     and automatically retry to "failed" once SQLite recovers!
    const straySendingId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 500;
    const encStrayBody = await pqSession.encryptLocalStringWithSession(null, "interrupted-stray-text", "msg");
    mock.db.messages.push({
      id: straySendingId,
      contactId: bobContact.id,
      groupId: null,
      direction: "out",
      body: encStrayBody,
      msgId: "stray_sending_9e",
      blocks: [],
      signatureOk: true,
      status: "sending",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    let blockUnlockFail9e = true;
    let failAttempts9e = 0;
    const failUnlockSpy9e = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (id === straySendingId && st === "failed" && blockUnlockFail9e) {
        failAttempts9e += 1;
        throw new Error("sqlite busy on unlock sending->failed");
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(failAttempts9e).toBeGreaterThanOrEqual(1);
    // Immediately after unlock while failed write is blocked, BOTH DB and UI MUST remain "sending"!
    expect(mock.db.messages.find((m) => m.id === straySendingId)?.status).toBe("sending");
    expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === straySendingId)?.status).toBe("sending");
    // Unblock -> automatic backoff retry commits "failed" to BOTH DB and UI!
    blockUnlockFail9e = false;
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === straySendingId)?.status).toBe("failed");
        expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === straySendingId)?.status).toBe("failed");
      },
      { timeout: 3000 },
    );
    failUnlockSpy9e.mockRestore();

    // 9f-i. Round-9 Important 1: 499 normal queued + A paused in snapshot #1 -> A receives ALL delivered & exits cleanly as "sent" ->
    //       B enters filling map back to 500 -> release A -> A MUST NOT rebuild or evict any of the 500 valid routes!
    const norm499: Array<Record<string, unknown>> = [];
    const norm499Ids: number[] = [];
    const baseNormId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 3000;
    const normStartTs = Date.now() - 5000;
    for (let i = 0; i < 499; i += 1) {
      const nid = baseNormId + i;
      norm499Ids.push(nid);
      mock.db.messages.push({
        id: nid,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: encE1Body,
        msgId: `norm9f_man_${i}`,
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: null,
        channel: "relay",
        createdAt: normStartTs + i,
      });
      norm499.push({
        sid: `norm9f_sid_${i}`,
        targetKey: String(bobContact.id),
        msgRecordId: nid,
        manifestMsgId: `norm9f_man_${i}`,
        relayUrl: "wss://relay-r9-9f.example",
        deliveryMode: "chunked",
        multiPacket: true,
        remainingQueuedMsgIds: [`norm9f_chk_${i}`],
        createdAt: normStartTs + i,
      });
    }
    const encNorm499 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(norm499), "pending-att-delivery");
    mock.db.settings.set("pendingAttachmentDeliveriesEnc", encNorm499);
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    const a9fMsgIds: string[] = [];
    let collectingA9f = true;
    let b9fFramesSent = 0;
    const ws9f = await connectRelaySession("wss://relay-r9-9f.example", "tok_r9_9f", (ws, frame) => {
      if (collectingA9f) a9fMsgIds.push(String(frame.msg_id));
      else b9fFramesSent += 1;
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });

    let releaseEnc9fA!: () => void;
    let enc9fAPaused = false;
    const pauseEnc9fSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, ctx) => {
      if (ctx === "pending-att-delivery" && !enc9fAPaused) {
        enc9fAPaused = true;
        await new Promise<void>((resolve) => {
          releaseEnc9fA = resolve;
        });
      }
      return origEncLocal(h, plain, ctx);
    });

    const send9fAPromise = store.sendFile(
      { contact: bobContact },
      { name: "r9-imp1-A.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x97) },
    );
    await waitFor(() => expect(enc9fAPaused).toBe(true));
    expect(a9fMsgIds).toHaveLength(2);
    collectingA9f = false;

    // Deliver ALL packets for A while A's initial snapshot encryption is paused -> A commits "sent" and cleanly exits pendingAttachmentDeliveryRef!
    await act(async () => {
      ws9f.emit({ type: "delivered", msg_id: a9fMsgIds[0], to: bobFpr });
      ws9f.emit({ type: "delivered", msg_id: a9fMsgIds[1], to: bobFpr });
    });
    await waitFor(() => {
      const mA = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r9-imp1-A.bin"));
      expect(mA?.status).toBe("sent");
    });

    // Now B enters and fills the map back to 500 (499 norm + B) — wait deterministically for B's manifest+chunk frames BEFORE releasing A!
    const send9fBPromise = store.sendFile(
      { contact: bobContact },
      { name: "r9-imp1-B.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x98) },
    );
    await waitFor(() => expect(b9fFramesSent).toBeGreaterThanOrEqual(2));
    await new Promise((r) => setTimeout(r, 20));
    releaseEnc9fA();
    const [res9fA, res9fB] = await act(async () => Promise.all([send9fAPromise, send9fBPromise]));
    pauseEnc9fSpy.mockRestore();

    // ALL 499 norm routes (including oldest norm9f_sid_0!) + B MUST remain intact, and completed A MUST NOT be re-inserted!
    const rawAfter9f = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const arrAfter9f = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawAfter9f, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ sid: string }>;
    expect(arrAfter9f.some((x) => x.sid === "norm9f_sid_0")).toBe(true);
    expect(arrAfter9f.some((x) => x.sid === res9fB.storageId)).toBe(true);
    expect(arrAfter9f.some((x) => x.sid === res9fA.storageId)).toBe(false);
    expect(arrAfter9f).toHaveLength(500);

    const norm499Set = new Set(norm499Ids);
    mock.db.messages = mock.db.messages.filter((m) => !norm499Set.has(m.id));
    mock.db.settings.delete("pendingAttachmentDeliveriesEnc");

    // 9f-ii. Round-9 Important 2: Epoch-mismatch retry inside withSameSessionEpochRetry MUST re-check persistedReceiptVersion
    //        before executing the 2nd messageSetStatus("queued") attempt!
    const imp2Ids: string[] = [];
    const ws9f2 = await connectRelaySession("wss://relay-r9-imp2.example", "tok_r9_imp2", (ws, frame) => {
      imp2Ids.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    let epochBumpTriggered = false;
    let queuedDbCallsBeforeUnblock = 0;
    let blockSettingsImp2 = false;
    let blockBodyImp2 = false;
    const settingsImp2Spy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeliveriesEnc" && blockSettingsImp2) {
        throw new Error("sqlite busy on imp2 delta");
      }
      return origSettingsSet(k, v, ep, tok);
    });
    const bodyImp2Spy = vi.spyOn(tauri, "messageUpdateBody").mockImplementation(async (id, body, ep) => {
      if (blockBodyImp2) throw new Error("sqlite busy on imp2 body");
      return origUpdateBody(id, body, ep);
    });
    const statusImp2Spy = vi.spyOn(tauri, "messageSetStatus").mockImplementation(async (id, st, ep, tok) => {
      if (st === "queued") {
        if (blockSettingsImp2 || !epochBumpTriggered) queuedDbCallsBeforeUnblock += 1;
        if (!epochBumpTriggered) {
          epochBumpTriggered = true;
          // Trigger REAL same-session workspaceEpoch advance via clearWipePassphrase (S:18600),
          // plus an intervening unpersisted partial delivered BEFORE attempt #2 inside withSameSessionEpochRetry!
          await store.clearWipePassphrase(pass);
          blockSettingsImp2 = true;
          blockBodyImp2 = true;
          ws9f2.emit({ type: "delivered", msg_id: imp2Ids[0], to: bobFpr });
          // Let origSetStatus reject naturally with real epoch-mismatch error for stale `ep`!
          return origSetStatus(id, st, ep, tok);
        }
      }
      return origSetStatus(id, st, ep, tok);
    });
    await act(async () => {
      await store.sendFile(
        { contact: bobContact },
        { name: "r9-imp2-epoch.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x99) },
      );
    });
    expect(epochBumpTriggered).toBe(true);
    // Attempt #2 inside withSameSessionEpochRetry MUST have been intercepted BEFORE invoking tauri.messageSetStatus!
    expect(queuedDbCallsBeforeUnblock).toBe(1);
    const msgImp2 = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("r9-imp2-epoch.bin"))!;
    expect(mock.db.messages.find((m) => m.id === msgImp2.id)?.status).toBe("sending");
    expect(msgImp2.status).toBe("sending");
    // Unblock persistence -> once delta persists, deferred retry commits "queued" cleanly!
    blockSettingsImp2 = false;
    blockBodyImp2 = false;
    await waitFor(
      () => {
        expect(mock.db.messages.find((m) => m.id === msgImp2.id)?.status).toBe("queued");
        expect((store.messages[String(bobContact.id)] ?? []).find((m) => m.id === msgImp2.id)?.status).toBe("queued");
      },
      { timeout: 3000 },
    );
    statusImp2Spy.mockRestore();
    settingsImp2Spy.mockRestore();
    bodyImp2Spy.mockRestore();

    // 9g-i. Round-10 Important 1: 499 other-contact routes + Carol streaming retry paused in attachmentAssemble ->
    //       deleteContact(Carol) removes Carol + B fills Bob's map to 500 -> release Carol's assemble (rejects) ->
    //       Carol MUST exit early without re-registering or evicting any of the 500 valid Bob routes!
    const carolKey = await pgp.generateIdentity({ name: "CarolR10", email: "cr10@example.org", passphrase: pass });
    keyLookupMap.set(carolKey.fingerprint.toLowerCase(), carolKey.publicKey);
    let carolContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      carolContact = await store.addContactFromKey(carolKey.publicKey, "CarolR10");
    });
    // Create a failed outgoing attachment for Carol WITH a verified local copy
    await connectRelaySession("wss://relay-r10-9g.example", "tok_r10_9g_fail", (ws, frame) => {
      ws.emit({ type: "error", code: "forbidden", op: "send", msg_id: frame.msg_id, message: "blocked" });
    });
    await expect(
      store.sendFile(
        { contact: carolContact },
        { name: "r10-carol-stream.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xa1) },
      ),
    ).rejects.toThrow();
    await waitFor(() => {
      expect(
        (store.messages[String(carolContact.id)] ?? []).some(
          (m) => m.body.includes("r10-carol-stream.bin") && m.status === "failed",
        ),
      ).toBe(true);
    });
    const carolFailedMsg = (store.messages[String(carolContact.id)] ?? []).find(
      (m) => m.body.includes("r10-carol-stream.bin") && m.status === "failed",
    )!;

    // Pre-seed 499 normal queued routes for Bob
    const norm9g: Array<Record<string, unknown>> = [];
    const norm9gIds: number[] = [];
    const base9gId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 4000;
    const ts9g = Date.now() - 5000;
    for (let i = 0; i < 499; i += 1) {
      const nid = base9gId + i;
      norm9gIds.push(nid);
      mock.db.messages.push({
        id: nid,
        contactId: bobContact.id,
        groupId: null,
        direction: "out",
        body: encE1Body,
        msgId: `norm9g_man_${i}`,
        blocks: [],
        signatureOk: true,
        status: "queued",
        senderFpr: null,
        channel: "relay",
        createdAt: ts9g + i,
      });
      norm9g.push({
        sid: `norm9g_sid_${i}`,
        targetKey: String(bobContact.id),
        msgRecordId: nid,
        manifestMsgId: `norm9g_man_${i}`,
        relayUrl: "wss://relay-r10-9g.example",
        deliveryMode: "chunked",
        multiPacket: true,
        remainingQueuedMsgIds: [`norm9g_chk_${i}`],
        createdAt: ts9g + i,
      });
    }
    const encNorm9g = await pqSession.encryptLocalStringWithSession(null, JSON.stringify(norm9g), "pending-att-delivery");
    mock.db.settings.set("pendingAttachmentDeliveriesEnc", encNorm9g);
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await connectRelaySession("wss://relay-r10-9g.example", "tok_r10_9g_2", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });

    const origAssemble9g = tauri.attachmentAssemble;
    let releaseCarolAssemble!: () => void;
    let carolAssemblePaused = false;
    const carolAssembleSpy = vi.spyOn(tauri, "attachmentAssemble").mockImplementationOnce(async (..._args) => {
      carolAssemblePaused = true;
      await new Promise<void>((resolve) => {
        releaseCarolAssemble = resolve;
      });
      throw new Error("deleted slot during assemble");
    });
    const carolRetryPromise = store.retryMessage(carolFailedMsg);
    await waitFor(() => expect(carolAssemblePaused).toBe(true));

    // Delete Carol while her streaming retry is paused in attachmentAssemble -> clears Carol's tracker & tombstones slot
    await act(async () => {
      await store.deleteContact(carolContact.id);
    });
    // Send attachment B to Bob -> fills map back to 500 (499 norm9g + B)
    const res9gB = await act(async () =>
      store.sendFile(
        { contact: bobContact },
        { name: "r10-bob-fill500.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xa2) },
      ),
    );
    // Release Carol's paused attachmentAssemble -> MUST exit early WITHOUT evicting norm9g_sid_0, writing Carol back, OR emitting misleading "已保留原消息与原副本" toast!
    releaseCarolAssemble();
    await act(async () => {
      await carolRetryPromise;
    });
    carolAssembleSpy.mockRestore();
    void origAssemble9g;
    expect(store.toasts.some((t) => t.text.includes("已保留原消息与原副本"))).toBe(false);
    // Round-12 Minor 2: Deleted parent MUST NOT leave an orphaned "sending" transfer card in fileTransfers!
    expect(Object.values(store.fileTransfers).some((t) => t.name === "r10-carol-stream.bin" && t.status === "sending")).toBe(false);

    const rawAfter9g = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const arrAfter9g = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawAfter9g, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ sid: string; targetKey: string }>;
    expect(arrAfter9g.some((x) => x.sid === "norm9g_sid_0")).toBe(true);
    expect(arrAfter9g.some((x) => x.sid === res9gB.storageId)).toBe(true);
    expect(arrAfter9g.some((x) => x.targetKey === String(carolContact.id))).toBe(false);
    expect(arrAfter9g).toHaveLength(500);

    const norm9gSet = new Set(norm9gIds);
    mock.db.messages = mock.db.messages.filter((m) => !norm9gSet.has(m.id));
    mock.db.settings.delete("pendingAttachmentDeliveriesEnc");

    // 9g-ii. Round-10 Important 2: Stale cleanupAttachmentsFromMessages paused in fileTransferList() across lock/re-unlock
    //        MUST NOT clear the newly unlocked session's tracker for the same numeric contact ID or write with the new writeToken!
    await connectRelaySession("wss://relay-r10-9g2.example", "tok_r10_9g2", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    const daveKey = await pgp.generateIdentity({ name: "DaveR10", email: "dr10@example.org", passphrase: pass });
    keyLookupMap.set(daveKey.fingerprint.toLowerCase(), daveKey.publicKey);
    let daveContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      daveContact = await store.addContactFromKey(daveKey.publicKey, "DaveR10");
    });
    const resDave = await act(async () =>
      store.sendFile(
        { contact: daveContact },
        { name: "r10-dave-queued.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xa3) },
      ),
    );
    const origFtList = tauri.fileTransferList;
    let releaseStaleFtList!: () => void;
    let staleFtListPaused = false;
    const pauseFtListSpy = vi.spyOn(tauri, "fileTransferList").mockImplementation(async () => {
      if (!staleFtListPaused && !mock.db.contacts.some((c) => c.id === daveContact.id)) {
        staleFtListPaused = true;
        await new Promise<void>((resolve) => {
          releaseStaleFtList = resolve;
        });
      }
      return origFtList();
    });
    const deleteDavePromise = store.deleteContact(daveContact.id);
    await waitFor(() => expect(staleFtListPaused).toBe(true));

    // Synchronously BEFORE fileTransferList resolved, Dave's tracker MUST ALREADY have been pruned!
    await waitFor(async () => {
      const rawBeforeUnlock = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
      const arrBeforeUnlock = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, rawBeforeUnlock, "pending-att-delivery", { allowLegacyPlaintext: false }),
      ) as Array<{ sid: string }>;
      expect(arrBeforeUnlock.some((x) => x.sid === resDave.storageId)).toBe(false);
    });

    // Lock & re-unlock (new sessionEpoch & writeToken!), simulate a newly switched profile having a contact with the SAME numeric ID and active queued tracker!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    mock.db.contacts.push({
      id: daveContact.id,
      name: "Profile2SameId",
      publicKey: daveKey.publicKey,
      fingerprint: daveKey.fingerprint,
      verified: false,
      createdAt: Date.now(),
    });
    const newSessionMsgId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 900;
    mock.db.messages.push({
      id: newSessionMsgId,
      contactId: daveContact.id,
      groupId: null,
      direction: "out",
      body: encE1Body,
      msgId: "new_sess_man_same_id",
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const newSessEntry = [
      {
        sid: "new_sess_sid_same_cid",
        targetKey: String(daveContact.id),
        msgRecordId: newSessionMsgId,
        manifestMsgId: "new_sess_man_same_id",
        relayUrl: "wss://relay-r10-9g2.example",
        deliveryMode: "chunked",
        multiPacket: true,
        remainingQueuedMsgIds: ["new_sess_chk_same_id"],
        createdAt: Date.now(),
      },
    ];
    mock.db.settings.set(
      "pendingAttachmentDeliveriesEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify(newSessEntry), "pending-att-delivery"),
    );
    // Re-unlock so new_sess_sid_same_cid hydrates into live pendingAttachmentDeliveryRef of the new session,
    // AND connect relay with REAL auth_ok device_sync_enabled + device_count so multi-device sync is genuinely active!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // Round-12 Important 2: Dave's verified disk slot interrupted by lock mid-deleteContact MUST have been shredded on unlock via pendingAttachmentDeletionsEnc!
    expect((await tauri.attachmentInfo(resDave.storageId!)).exists).toBe(false);

    const wsNewProfile = await connectRelaySession(
      "wss://relay-r10-9g2.example",
      "tok_r10_newprof",
      undefined,
      { device_sync_enabled: true, device_count: 2 },
    );
    await waitFor(() => {
      expect(store.relayDeviceSyncEnabled).toBe(true);
      expect(store.relayDeviceCount).toBe(2);
    });
    const sentBeforeRelease = wsNewProfile.sent.length;

    const settingsSpyAfterSwitch = vi.spyOn(tauri, "settingsSet");
    settingsSpyAfterSwitch.mockClear();
    // Release stale fileTransferList from old session -> MUST exit without touching new session's tracker, writing snapshot, OR broadcasting stale sync_send!
    releaseStaleFtList();
    await deleteDavePromise;
    await new Promise((r) => setTimeout(r, 60));
    expect(settingsSpyAfterSwitch).not.toHaveBeenCalledWith(
      "pendingAttachmentDeliveriesEnc",
      expect.anything(),
      expect.anything(),
      expect.anything(),
    );
    const emittedAfterRelease = wsNewProfile.sent.slice(sentBeforeRelease);
    expect(emittedAfterRelease.some((f) => f.type === "sync_send")).toBe(false);
    const rawFinal9g2 = mock.db.settings.get("pendingAttachmentDeliveriesEnc")!;
    const arrFinal9g2 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawFinal9g2, "pending-att-delivery", { allowLegacyPlaintext: false }),
    ) as Array<{ sid: string }>;
    expect(arrFinal9g2.some((x) => x.sid === "new_sess_sid_same_cid")).toBe(true);
    settingsSpyAfterSwitch.mockRestore();
    pauseFtListSpy.mockRestore();

    // 9g-iii. Round-11/12 Important 1 & 2: Outgoing attachment enqueued AFTER deleteContact captured snapMsgs
    //         AND even after receiving ALL delivered (clearing its tracker!) MUST STILL be physically shredded via live+snap merge!
    const erinKey = await pgp.generateIdentity({ name: "ErinR11", email: "er11@example.org", passphrase: pass });
    const erinFpr = erinKey.fingerprint.toLowerCase();
    keyLookupMap.set(erinFpr, erinKey.publicKey);
    let erinContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      erinContact = await store.addContactFromKey(erinKey.publicKey, "ErinR11");
    });
    const erinConcurrentMsgIds: string[] = [];
    let captureErinConcurrent = false;
    const wsErin = await connectRelaySession("wss://relay-r11-9g3.example", "tok_r11_9g3", (ws, frame) => {
      if (captureErinConcurrent) erinConcurrentMsgIds.push(String(frame.msg_id));
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
    });
    // Create an initial message for Erin so deleteContact captures snapMsgs with maxSnapTs
    await act(async () => {
      await store.sendFile(
        { contact: erinContact },
        { name: "r11-erin-init.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xb1) },
      );
    });
    const erinInitTs = (store.messages[String(erinContact.id)] ?? [])[0]!.createdAt;

    // Pause the FIRST fileTransferList() inside deleteContact (right AFTER snapMsgs is captured, BEFORE contactDeleteConditional)
    let releaseErinCollect!: () => void;
    let erinCollectPaused = false;
    const pauseErinCollectSpy = vi.spyOn(tauri, "fileTransferList").mockImplementationOnce(async () => {
      erinCollectPaused = true;
      await new Promise<void>((resolve) => {
        releaseErinCollect = resolve;
      });
      return origFtList();
    });
    const deleteErinPromise = store.deleteContact(erinContact.id);
    await waitFor(() => expect(erinCollectPaused).toBe(true));

    // Concurrently send a new attachment for Erin (NOT in snapMsgs), AND deliver ALL its packets so its tracker is cleared BEFORE deleteContact resumes!
    captureErinConcurrent = true;
    const concurrentErinRes = await act(async () =>
      store.sendFile(
        { contact: erinContact },
        { name: "r11-erin-concurrent.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xb2) },
        { createdAt: erinInitTs - 1 },
      ),
    );
    captureErinConcurrent = false;
    expect(erinConcurrentMsgIds).toHaveLength(2);
    await act(async () => {
      wsErin.emit({ type: "delivered", msg_id: erinConcurrentMsgIds[0], to: erinFpr });
      wsErin.emit({ type: "delivered", msg_id: erinConcurrentMsgIds[1], to: erinFpr });
    });
    await waitFor(() => {
      const m = (store.messages[String(erinContact.id)] ?? []).find((x) => x.body.includes("r11-erin-concurrent.bin"));
      expect(m?.status).toBe("sent");
    });
    expect((await tauri.attachmentInfo(concurrentErinRes.storageId!)).exists).toBe(true);

    // Release deleteContact -> merging live messages with snapMsgs MUST physically shred concurrentErinRes.storageId even though its tracker was already cleared!
    releaseErinCollect();
    await act(async () => {
      await deleteErinPromise;
    });
    pauseErinCollectSpy.mockRestore();
    expect((await tauri.attachmentInfo(concurrentErinRes.storageId!)).exists).toBe(false);
  }, 60000);

  it("Round-13 regressions (Critical + Important 1..4 + Minor): shared verified slot protection, pre-commit WAL fail-closed, >2000 sharded v2 queue without truncation, dual-delete gating + non-resurrecting unlock, sync-delete live merge, and lock chain reset", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "Round13-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR13", email: "ar13@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();

    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      onSend?: (ws: FakeRelaySocket, frame: Record<string, unknown>) => void,
      extraAuthOk?: Record<string, unknown>,
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          onSend?.(ws, frame);
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR13",
          nonce: `nr13_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    const origSettingsSet = tauri.settingsSet;
    const origContactDeleteGuarded = tauri.contactDeleteGuarded;
    const origFtList = tauri.fileTransferList;
    const origFtDelete = tauri.fileTransferDelete;

    // 9h-i (Round-13 Critical): Two conversations referencing the SAME verified storageId ->
    //      deleting one conversation MUST preserve the shared verified disk slot, MUST NOT enqueue it into pendingAttachmentDeletionsEnc,
    //      and MUST keep the surviving conversation intact!
    const bobKey = await pgp.generateIdentity({ name: "BobR13", email: "br13@example.org", passphrase: pass });
    const frankKey = await pgp.generateIdentity({ name: "FrankR13", email: "fr13@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(bobKey.fingerprint), bobKey.publicKey);
    keyLookupMap.set(normalizeFpr(frankKey.fingerprint), frankKey.publicKey);
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let frankContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "BobR13");
      frankContact = await store.addContactFromKey(frankKey.publicKey, "FrankR13");
    });
    await connectRelaySession("wss://relay-r13-1.example", "tok_r13_1", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
    });
    const sharedRes = await act(async () =>
      store.sendFile(
        { contact: bobContact },
        { name: "shared-verified.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xc1) },
      ),
    );
    const sharedSid = sharedRes.storageId!;
    expect((await tauri.attachmentInfo(sharedSid)).exists).toBe(true);
    const bobMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes("shared-verified.bin"))!;
    const encSharedBody = await pqSession.encryptLocalStringWithSession(null, bobMsg.body, "msg");
    mock.db.messages.push({
      id: Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: frankContact.id,
      groupId: null,
      direction: "out",
      body: encSharedBody,
      msgId: "r13_shared_copy_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    // Reload so Frank's shared-slot message hydrates cleanly into live messagesRef
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((store.messages[String(frankContact.id)] ?? []).some((m) => m.body.includes(sharedSid))).toBe(true);

    await act(async () => {
      await store.deleteContact(frankContact.id);
    });
    expect(store.contacts.some((c) => c.id === frankContact.id)).toBe(false);
    expect((await tauri.attachmentInfo(sharedSid)).exists).toBe(true);
    expect((store.messages[String(bobContact.id)] ?? []).some((m) => m.body.includes(sharedSid))).toBe(true);
    const rawDelAfterShared = mock.db.settings.get("pendingAttachmentDeletionsEnc");
    if (rawDelAfterShared) {
      const parsedDelAfterShared = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, rawDelAfterShared, "pending-att-deletions", { allowLegacyPlaintext: false }),
      ) as string[];
      expect(parsedDelAfterShared).not.toContain(sharedSid);
    }

    // 9h-ii (Round-13 Important 1): WAL pre-commit fail-closed when pendingAttachmentDeletionsEnc write fails,
    //       AND locking immediately inside contactDeleteGuarded (before cleanupAttachmentsFromMessages starts)
    //       STILL shreds the verified disk copy on next unlock!
    const graceKey = await pgp.generateIdentity({ name: "GraceR13", email: "gr13@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(graceKey.fingerprint), graceKey.publicKey);
    let graceContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      graceContact = await store.addContactFromKey(graceKey.publicKey, "GraceR13");
    });
    await connectRelaySession("wss://relay-r13-2.example", "tok_r13_2", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
    });
    const graceRes = await act(async () =>
      store.sendFile(
        { contact: graceContact },
        { name: "grace-wal.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xc2) },
      ),
    );
    const graceSid = graceRes.storageId!;
    expect((await tauri.attachmentInfo(graceSid)).exists).toBe(true);

    // Part A: fail-closed when WAL persist rejects
    const failWalSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeletionsEnc") throw new Error("disk full on pending deletions WAL");
      return origSettingsSet(k, v, ep, tok);
    });
    await expect(store.deleteContact(graceContact.id)).rejects.toThrow(/待删附件队列|disk full/i);
    failWalSpy.mockRestore();
    expect(mock.db.contacts.some((c) => c.id === graceContact.id)).toBe(true);
    expect(store.contacts.some((c) => c.id === graceContact.id)).toBe(true);
    expect((await tauri.attachmentInfo(graceSid)).exists).toBe(true);

    // Part B: lock immediately right after contactDeleteGuarded commits (before cleanupAttachmentsFromMessages ever runs)
    const lockMidDeleteSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async (cid, opts) => {
      const res = await origContactDeleteGuarded(cid, opts);
      act(() => store.lock());
      return res;
    });
    await act(async () => {
      await store.deleteContact(graceContact.id);
    });
    lockMidDeleteSpy.mockRestore();
    await waitFor(() => expect(store.unlocked).toBe(false));
    expect(mock.db.contacts.some((c) => c.id === graceContact.id)).toBe(false);
    // Still exists while locked, then unlock MUST shred it via pre-committed WAL!
    expect((await tauri.attachmentInfo(graceSid)).exists).toBe(true);
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(graceSid)).exists).toBe(false);

    // 9h-iii (Round-13 Important 2): >2,000 pending deletions persist as Copy-on-Write v2 generation chunks WITHOUT truncation;
    //        unlock shreds BOTH index-0 and index-2049 real verified slots and cleans up old generation chunk keys!
    const shardSidFirst = "0000000000000000000000000000aa01";
    const shardSidLast = "0000000000000000000000000000aa99";
    await tauri.attachmentPutChunk(shardSidFirst, 0, b64(new Uint8Array(64).fill(0x11)));
    await tauri.attachmentAssemble(shardSidFirst, 1);
    await tauri.attachmentMarkVerified(shardSidFirst, { format: "pga2", plainSize: 64, sha256: shardSidFirst.repeat(2), totalChunks: 1 });
    await tauri.attachmentPutChunk(shardSidLast, 0, b64(new Uint8Array(64).fill(0x22)));
    await tauri.attachmentAssemble(shardSidLast, 1);
    await tauri.attachmentMarkVerified(shardSidLast, { format: "pga2", plainSize: 64, sha256: shardSidLast.repeat(2), totalChunks: 1 });
    expect((await tauri.attachmentInfo(shardSidFirst)).exists).toBe(true);
    expect((await tauri.attachmentInfo(shardSidLast)).exists).toBe(true);

    // Seed 2048 dummy hex IDs + shardSidFirst (at index 0) in v1 array, lock/unlock with attachmentDelete blocked ONCE so
    // unlock keeps all 2049 items in pendingAttachmentDeletionsRef, then delete a contact whose attachment adds shardSidLast -> 2050 items -> v2 gen=1 with 5 chunks!
    const largeList: string[] = [shardSidFirst];
    for (let i = 1; i < 2049; i += 1) {
      largeList.push(`deadbeef${i.toString(16).padStart(24, "0")}`);
    }
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify(largeList), "pending-att-deletions"),
    );
    const origAttDel = tauri.attachmentDelete;
    const blockAllAttDelSpy = vi.spyOn(tauri, "attachmentDelete").mockRejectedValue(new Error("temporary fs busy"));
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // Trigger a contact delete referencing shardSidLast -> appends shardSidLast to the 2049-item queue (2050 items total -> 5 v2 CoW chunks!)
    const shardContactKey = await pgp.generateIdentity({ name: "ShardR13", email: "sr13@example.org", passphrase: pass });
    let shardContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      shardContact = await store.addContactFromKey(shardContactKey.publicKey, "ShardR13");
    });
    const shardMsgBody = encodeAttachmentMessage({
      fileId: shardSidLast,
      storageId: shardSidLast,
      name: "shard-last.bin",
      mime: "application/octet-stream",
      size: 64,
      sha256: shardSidLast.repeat(2),
      totalChunks: 1,
    });
    mock.db.messages.push({
      id: Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: shardContact.id,
      groupId: null,
      direction: "out",
      body: await pqSession.encryptLocalStringWithSession(null, shardMsgBody, "msg"),
      msgId: "r13_shard_last_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await act(async () => {
      await store.deleteContact(shardContact.id);
    });
    // Inspect persisted v2 index + generation-prefixed chunks: MUST have 5 chunks and zero truncation!
    const rawV2Index = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    const parsedV2Index = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawV2Index, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as { v: number; gen: number; chunkCount: number };
    expect(parsedV2Index.v).toBe(2);
    expect(parsedV2Index.gen).toBeGreaterThanOrEqual(1);
    expect(parsedV2Index.chunkCount).toBe(5);
    const v2Gen = parsedV2Index.gen;
    const chunk0Plain = JSON.parse(
      await pqSession.decryptLocalStringWithSession(
        null,
        mock.db.settings.get(`pendingAttachmentDeletionsEnc_cg${v2Gen}_0`)!,
        "pending-att-deletions",
        { allowLegacyPlaintext: false },
      ),
    ) as string[];
    const chunk4Plain = JSON.parse(
      await pqSession.decryptLocalStringWithSession(
        null,
        mock.db.settings.get(`pendingAttachmentDeletionsEnc_cg${v2Gen}_4`)!,
        "pending-att-deletions",
        { allowLegacyPlaintext: false },
      ),
    ) as string[];
    expect(chunk0Plain[0]).toBe(shardSidFirst);
    expect(chunk4Plain).toContain(shardSidLast);

    // Restore attachmentDelete, lock & unlock -> ALL 2050 items (including index 0 and index 2049) shredded and chunk keys cleared!
    blockAllAttDelSpy.mockRestore();
    void origAttDel;
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(shardSidFirst)).exists).toBe(false);
    expect((await tauri.attachmentInfo(shardSidLast)).exists).toBe(false);
    await waitFor(async () => {
      const shrunkRaw = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
      const shrunkArr = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, shrunkRaw, "pending-att-deletions", { allowLegacyPlaintext: false }),
      ) as string[];
      expect(shrunkArr).toEqual([]);
      expect(mock.db.settings.get(`pendingAttachmentDeletionsEnc_cg${v2Gen}_0`)).toBe("");
      expect(mock.db.settings.get(`pendingAttachmentDeletionsEnc_cg${v2Gen}_4`)).toBe("");
    });

    // 9h-iv (Round-13 Important 3): When attachmentDelete succeeds but fileTransferDelete FAILS,
    //       sid MUST remain queued in pendingAttachmentDeletionsEnc; on unlock, prepareUnlockedWorkspace MUST NOT resurrect
    //       the pending-deletion transfer checkpoint into store.fileTransfers, and MUST remove both once fileTransferDelete recovers!
    const hankKey = await pgp.generateIdentity({ name: "HankR13", email: "hr13@example.org", passphrase: pass });
    const hankFpr = normalizeFpr(hankKey.fingerprint);
    keyLookupMap.set(hankFpr, hankKey.publicKey);
    let hankContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      hankContact = await store.addContactFromKey(hankKey.publicKey, "HankR13");
    });
    const hankSid = "aabbccddeeff00112233445566778899";
    await tauri.attachmentPutChunk(hankSid, 0, b64(new Uint8Array(64).fill(0x33)));
    const hankMsgBody = encodeAttachmentMessage({
      fileId: hankSid,
      storageId: hankSid,
      name: "hank-checkpoint.bin",
      mime: "application/octet-stream",
      size: 128,
      sha256: hankSid.repeat(2),
      totalChunks: 2,
    });
    const hankMsgId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: hankMsgId,
      contactId: hankContact.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(null, hankMsgBody, "msg"),
      msgId: "r13_hank_msg",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: hankFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    const hankFtPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        manifest: {
          v: 1,
          kind: "file-manifest",
          fileId: hankSid,
          name: "hank-checkpoint.bin",
          mime: "application/octet-stream",
          size: 128,
          sha256: hankSid.repeat(2),
          chunkSize: 64,
          totalChunks: 2,
          fileKeyB64: b64(generateFileKey()),
        },
        receivedIndices: [0],
        msgId: hankMsgId,
        msgKey: String(hankContact.id),
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: hankSid,
      fileId: hankSid,
      senderFpr: hankFpr,
      direction: "in",
      contactId: hankContact.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: hankFtPayload,
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(store.fileTransfers[hankSid]).toBeDefined();

    // Round-14 Minor + Important 4: Phase-gated fault injection using real UnknownError (must NEVER be swallowed!)
    let hankPhase: "delete" | "unlock" | "retry" = "delete";
    let hankDeleteFails = 0;
    let hankUnlockFails = 0;
    const failHankFtDeleteSpy = vi.spyOn(tauri, "fileTransferDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === hankSid && hankPhase === "delete") {
        hankDeleteFails += 1;
        throw new Error("UnknownError: transient storage I/O failure on file_transfer_delete");
      }
      if (sid === hankSid && hankPhase === "unlock") {
        hankUnlockFails += 1;
        throw new Error("未知存储错误：file_transfer_delete 暂时不可用");
      }
      return origFtDelete(sid, ep, tok);
    });
    await act(async () => {
      await store.deleteContact(hankContact.id);
    });
    // Must fail exactly once (no redundant second call from transferIds loop) and remain queued despite "UnknownError"!
    expect(hankDeleteFails).toBe(1);
    const rawDelAfterHank = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    const arrDelAfterHank = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawDelAfterHank, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(arrDelAfterHank).toContain(hankSid);
    expect(mock.db.fileTransfers.has(hankSid)).toBe(true);

    // Lock & unlock while fileTransferDelete still fails during unlock phase -> MUST NOT resurrect hankSid in store.fileTransfers,
    // MUST genuinely fail during unlock, and then background retry in "retry" phase MUST delete the transfer row and clear the queue!
    hankPhase = "unlock";
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(hankUnlockFails).toBeGreaterThanOrEqual(1);
    expect(store.fileTransfers[hankSid]).toBeUndefined();
    expect(mock.db.fileTransfers.has(hankSid)).toBe(true);
    hankPhase = "retry";
    await waitFor(
      async () => {
        expect(mock.db.fileTransfers.has(hankSid)).toBe(false);
        const rawCleared = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
        const arrCleared = JSON.parse(
          await pqSession.decryptLocalStringWithSession(null, rawCleared, "pending-att-deletions", { allowLegacyPlaintext: false }),
        ) as string[];
        expect(arrCleared).not.toContain(hankSid);
      },
      { timeout: 3000 },
    );
    failHankFtDeleteSpy.mockRestore();

    // 9h-v (Round-13 Important 4): Incoming pigeon-sync-contact (action:"delete") merges live messages with snapMsgs
    //      so an older-timestamp outgoing attachment sent & fully delivered (tracker cleared) while fileTransferList paused
    //      is STILL physically shredded!
    const ivyKey = await pgp.generateIdentity({ name: "IvyR13", email: "ir13@example.org", passphrase: pass });
    const ivyFpr = normalizeFpr(ivyKey.fingerprint);
    keyLookupMap.set(ivyFpr, ivyKey.publicKey);
    let ivyContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      ivyContact = await store.addContactFromKey(ivyKey.publicKey, "IvyR13");
    });
    const ivyConcurrentMsgIds: string[] = [];
    let captureIvyConcurrent = false;
    const { ws: wsIvy, bundle: myBundle } = await connectRelaySession(
      "wss://relay-r13-5.example",
      "tok_r13_5",
      (ws, frame) => {
        if (captureIvyConcurrent) ivyConcurrentMsgIds.push(String(frame.msg_id));
        ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
      },
      { device_sync_enabled: true, device_count: 2 },
    );
    const ivyInitRes = await act(async () =>
      store.sendFile(
        { contact: ivyContact },
        { name: "ivy-init.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xd1) },
      ),
    );
    const ivyInitTs = (store.messages[String(ivyContact.id)] ?? [])[0]!.createdAt;

    let releaseIvySyncFt!: () => void;
    let ivySyncFtPaused = false;
    const pauseIvySyncFtSpy = vi.spyOn(tauri, "fileTransferList").mockImplementationOnce(async () => {
      ivySyncFtPaused = true;
      await new Promise<void>((resolve) => {
        releaseIvySyncFt = resolve;
      });
      return origFtList();
    });

    const syncDeletePayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-contact",
      originDeviceId: "sib_dev_r13",
      action: "delete",
      fingerprint: ivyFpr,
      updatedAt: ivyInitTs + 5000,
    };
    const syncDelMsgId = randomMsgId();
    const syncDelSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(syncDeletePayload),
      myFpr,
      [{ fpr: myFpr, bundle: myBundle }],
      { bundle: myBundle, ctx: { roomId: selfSyncRoomId(myFpr), msgId: syncDelMsgId, recipients: [myFpr] } },
    );
    const syncDelBlocks = splitMessageForNetwork(sealToBytes(syncDelSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: syncDelMsgId,
    }).map((b) => b.text);

    act(() => {
      wsIvy.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r13",
        msg_id: syncDelMsgId,
        blocks: syncDelBlocks,
        queue_id: 913,
      });
    });
    await waitFor(() => expect(ivySyncFtPaused).toBe(true));

    // Send concurrent older-timestamp attachment to Ivy & deliver all its packets (clearing its tracker) BEFORE releasing sync delete!
    captureIvyConcurrent = true;
    const ivyConcurrentRes = await act(async () =>
      store.sendFile(
        { contact: ivyContact },
        { name: "ivy-concurrent-oldts.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0xd2) },
        { createdAt: ivyInitTs - 1 },
      ),
    );
    captureIvyConcurrent = false;
    expect(ivyConcurrentMsgIds).toHaveLength(2);
    await act(async () => {
      wsIvy.emit({ type: "delivered", msg_id: ivyConcurrentMsgIds[0], to: ivyFpr });
      wsIvy.emit({ type: "delivered", msg_id: ivyConcurrentMsgIds[1], to: ivyFpr });
    });
    await waitFor(() => {
      const m = (store.messages[String(ivyContact.id)] ?? []).find((x) => x.body.includes("ivy-concurrent-oldts.bin"));
      expect(m?.status).toBe("sent");
    });
    expect((await tauri.attachmentInfo(ivyConcurrentRes.storageId!)).exists).toBe(true);

    releaseIvySyncFt();
    await waitFor(() => {
      expect(store.contacts.some((c) => c.id === ivyContact.id)).toBe(false);
      expect(wsIvy.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && (f.ids as number[]).includes(913))).toBe(true);
    });
    pauseIvySyncFtSpy.mockRestore();
    expect((await tauri.attachmentInfo(ivyInitRes.storageId!)).exists).toBe(false);
    expect((await tauri.attachmentInfo(ivyConcurrentRes.storageId!)).exists).toBe(false);

    // 9h-vi (Round-13 Minor): Hanging pendingAttachmentDeletionsEnc write in session 1 followed by lock()
    //       MUST reset pendingAttachmentDeletionsChainRef so session 2's delete completes without blocking!
    const jackKey = await pgp.generateIdentity({ name: "JackR13", email: "jr13@example.org", passphrase: pass });
    const kateKey = await pgp.generateIdentity({ name: "KateR13", email: "kr13@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(jackKey.fingerprint), jackKey.publicKey);
    keyLookupMap.set(normalizeFpr(kateKey.fingerprint), kateKey.publicKey);
    let jackContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let kateContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      jackContact = await store.addContactFromKey(jackKey.publicKey, "JackR13");
      kateContact = await store.addContactFromKey(kateKey.publicKey, "KateR13");
    });
    await connectRelaySession("wss://relay-r13-6.example", "tok_r13_6", (ws, frame) => {
      ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
    });
    await act(async () => {
      await store.sendFile(
        { contact: jackContact },
        { name: "jack-hang.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0xe1) },
      );
    });
    const kateRes = await act(async () =>
      store.sendFile(
        { contact: kateContact },
        { name: "kate-session2.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0xe2) },
      ),
    );
    let hungSession1 = false;
    const hangSession1Spy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeletionsEnc" && !hungSession1) {
        hungSession1 = true;
        return await new Promise<void>(() => {
          // Intentionally never settles (simulates stalled session-1 write)
        });
      }
      return origSettingsSet(k, v, ep, tok);
    });
    const jackDeletePromise = store.deleteContact(jackContact.id).catch(() => {});
    await waitFor(() => expect(hungSession1).toBe(true));

    // Lock resets pendingAttachmentDeletionsChainRef! Unlock session 2 and delete Kate -> MUST complete cleanly & shred Kate's slot!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    hangSession1Spy.mockRestore();
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await act(async () => {
      await store.deleteContact(kateContact.id);
    });
    expect(store.contacts.some((c) => c.id === kateContact.id)).toBe(false);
    expect((await tauri.attachmentInfo(kateRes.storageId!)).exists).toBe(false);
    void jackDeletePromise;
  }, 60000);

  it("Round-14 regressions (Critical + Important 2/3/4): decrypt-incomplete pauses physical deletion, shared tombstones filtered, WAL isolated from old retry + 5-pass non-convergence rollback, and incomplete shards block overwrite & checkpoint resurrection", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "Round14-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR14", email: "ar14@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (wsUrl: string, token: string) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR14",
          nonce: `nr14_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const origSettingsGet = tauri.settingsGet;
    const origSettingsSet = tauri.settingsSet;
    const origContactDeleteGuarded = tauri.contactDeleteGuarded;
    const origAttDel = tauri.attachmentDelete;
    const origDecryptBatch = pqSession.decryptLocalStringsBatchWithSession;
    const origDecryptSingle = pqSession.decryptLocalStringWithSession;

    // 9i-i (Round-14 Critical Part 1): Pre-committed WAL interrupted before DB delete + unlock where BOTH batch & single-row
    //      message decryption fail for the surviving attachment message -> reference index is incomplete, so unlock MUST PAUSE
    //      physical deletion (preserving in-use verified slot & pending queue), then clean unlock prunes WAL safely!
    const bobKey = await pgp.generateIdentity({ name: "BobR14", email: "br14@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(bobKey.fingerprint), bobKey.publicKey);
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "BobR14");
    });
    await connectRelaySession("wss://relay-r14-1.example", "tok_r14_1");
    const bobRes = await act(async () =>
      store.sendFile(
        { contact: bobContact },
        { name: "r14-protected-inuse.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x51) },
      ),
    );
    const sidProtected = bobRes.storageId!;
    expect((await tauri.attachmentInfo(sidProtected)).exists).toBe(true);
    // Simulate WAL pre-commit written before lock (message still exists in mock.db.messages!)
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([sidProtected]), "pending-att-deletions"),
    );

    const failMsgBatchSpy = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.aadScope === "msg")) throw new Error("transient batch msg decrypt error");
      return origDecryptBatch(h, items);
    });
    const failMsgSingleSpy = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (scope === "msg") throw new Error("transient single msg decrypt error");
      return origDecryptSingle(h, stored, scope, opts);
    });

    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // Slot MUST STILL EXIST and WAL MUST NOT be wiped while reference index is incomplete!
    expect((await tauri.attachmentInfo(sidProtected)).exists).toBe(true);
    const rawWalDuringIncomplete = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    failMsgBatchSpy.mockRestore();
    failMsgSingleSpy.mockRestore();
    const arrWalDuringIncomplete = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawWalDuringIncomplete, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(arrWalDuringIncomplete).toContain(sidProtected);

    // Clean re-unlock -> now Bob's message decrypts cleanly -> slot STILL exists and WAL prunes sidProtected!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(sidProtected)).exists).toBe(true);
    await waitFor(async () => {
      const rawPruned = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
      const arrPruned = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, rawPruned, "pending-att-deletions", { allowLegacyPlaintext: false }),
      ) as string[];
      expect(arrPruned).toEqual([]);
    });

    // 9i-ii (Round-14 Critical Part 2 & Round-15 Minor): Shared storageId between Bob and Leo + non-shared positive control
    //       leoPrivateSid -> deleting Leo MUST write leoPrivateSid into production key "pigeon_sync_img_tombstones_v1"
    //       while EXCLUDING shared sidProtected (never silently skipped)!
    const leoKey = await pgp.generateIdentity({ name: "LeoR14", email: "lr14@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(leoKey.fingerprint), leoKey.publicKey);
    let leoContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      leoContact = await store.addContactFromKey(leoKey.publicKey, "LeoR14");
    });
    const leoPrivateSid = "cccc1111222233334444555566667777";
    await tauri.attachmentPutChunk(leoPrivateSid, 0, b64(new Uint8Array(64).fill(0x5a)));
    await tauri.attachmentAssemble(leoPrivateSid, 1);
    await tauri.attachmentMarkVerified(leoPrivateSid, {
      format: "pga2",
      plainSize: 64,
      sha256: leoPrivateSid.repeat(2),
      totalChunks: 1,
    });
    const leoPrivateBody = encodeAttachmentMessage({
      fileId: leoPrivateSid,
      storageId: leoPrivateSid,
      name: "r14-leo-private.bin",
      mime: "application/octet-stream",
      size: 64,
      sha256: leoPrivateSid.repeat(2),
      totalChunks: 1,
    });
    const bobSharedMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes(sidProtected))!;
    const baseMsgId9i2 = Math.max(0, ...mock.db.messages.map((m) => m.id));
    mock.db.messages.push(
      {
        id: baseMsgId9i2 + 1,
        contactId: leoContact.id,
        groupId: null,
        direction: "out",
        body: await pqSession.encryptLocalStringWithSession(null, bobSharedMsg.body, "msg"),
        msgId: "r14_leo_shared_msg",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "relay",
        createdAt: Date.now(),
      },
      {
        id: baseMsgId9i2 + 2,
        contactId: leoContact.id,
        groupId: null,
        direction: "out",
        body: await pqSession.encryptLocalStringWithSession(null, leoPrivateBody, "msg"),
        msgId: "r14_leo_private_msg",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "relay",
        createdAt: Date.now(),
      },
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await act(async () => {
      await store.deleteContact(leoContact.id);
    });
    expect((await tauri.attachmentInfo(sidProtected)).exists).toBe(true);
    expect((await tauri.attachmentInfo(leoPrivateSid)).exists).toBe(false);
    const rawSyncTombs = mock.db.settings.get("pigeon_sync_img_tombstones_v1");
    expect(rawSyncTombs).toBeTruthy();
    const parsedTombs = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawSyncTombs!, "sync-img-tombstones", { allowLegacyPlaintext: false }),
    ) as Record<string, number>;
    expect(Object.keys(parsedTombs)).toContain(leoPrivateSid);
    expect(Object.keys(parsedTombs)).not.toContain(sidProtected);

    // 9i-iii (Round-14 Important 2):
    //        Part A: Old background retry firing AFTER preCommit and BEFORE contactDeleteGuarded MUST NOT prune uncommitted
    //                miaSid from WAL even though Mia is still live; locking immediately after DB commit shreds miaSid on unlock!
    //        Part B: Non-convergent 5-pass preCommit MUST reject AND roll back ALL passes from WAL & memory!
    const miaKey = await pgp.generateIdentity({ name: "MiaR14", email: "mr14@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(miaKey.fingerprint), miaKey.publicKey);
    let miaContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      miaContact = await store.addContactFromKey(miaKey.publicKey, "MiaR14");
    });
    await connectRelaySession("wss://relay-r14-2.example", "tok_r14_2");
    const miaRes = await act(async () =>
      store.sendFile(
        { contact: miaContact },
        { name: "r14-mia-wal-isolated.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x52) },
      ),
    );
    const miaSid = miaRes.storageId!;
    const oldPendingSid = "11223344556677889900aabbccddeeff";
    await tauri.attachmentPutChunk(oldPendingSid, 0, b64(new Uint8Array(32).fill(0x09)));
    await tauri.attachmentAssemble(oldPendingSid, 1);
    await tauri.attachmentMarkVerified(oldPendingSid, { format: "pga2", plainSize: 32, sha256: oldPendingSid.repeat(2), totalChunks: 1 });
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([oldPendingSid]), "pending-att-deletions"),
    );

    // Fail oldPendingSid once during unlock so unlock schedules a 300ms background retry timer
    let oldPendingFailedOnUnlock = false;
    let oldPendingDeletedByRetry = false;
    const retryRaceAttSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === oldPendingSid && !oldPendingFailedOnUnlock) {
        oldPendingFailedOnUnlock = true;
        throw new Error("temporary fail on oldPendingSid during unlock");
      }
      if (sid === oldPendingSid) {
        oldPendingDeletedByRetry = true;
      }
      return origAttDel(sid, ep, tok);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(oldPendingFailedOnUnlock).toBe(true);

    // Immediately start deleteContact(Mia): pause inside contactDeleteGuarded until oldPendingSid's 300ms retry has run & persisted,
    // THEN commit contactDeleteGuarded and lock immediately!
    const pauseBeforeCommitSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async (cid, opts) => {
      await waitFor(() => expect(oldPendingDeletedByRetry).toBe(true), { timeout: 2500 });
      // Give the retry's persistPendingAttachmentDeletions a tick to flush to mock.db.settings
      await new Promise((r) => setTimeout(r, 40));
      const res = await origContactDeleteGuarded(cid, opts);
      act(() => store.lock());
      return res;
    });
    await act(async () => {
      await store.deleteContact(miaContact.id);
    });
    pauseBeforeCommitSpy.mockRestore();
    retryRaceAttSpy.mockRestore();
    await waitFor(() => expect(store.unlocked).toBe(false));
    expect(mock.db.contacts.some((c) => c.id === miaContact.id)).toBe(false);
    // Unlock MUST shred miaSid because old retry MUST NOT have wiped miaSid from WAL!
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(miaSid)).exists).toBe(false);
    expect((await tauri.attachmentInfo(oldPendingSid)).exists).toBe(false);

    // Part B: Non-convergent 5-pass preCommit rejects AND rolls back ALL 5 passes!
    const noahKey = await pgp.generateIdentity({ name: "NoahR14", email: "nr14@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(noahKey.fingerprint), noahKey.publicKey);
    let noahContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      noahContact = await store.addContactFromKey(noahKey.publicKey, "NoahR14");
    });
    await connectRelaySession("wss://relay-r14-3.example", "tok_r14_3");
    await act(async () => {
      await store.sendFile(
        { contact: noahContact },
        { name: "r14-noah-0.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x60) },
      );
    });
    let injectedPassCount = 0;
    const injectConcurrentOnWalSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      const res = await origSettingsSet(k, v, ep, tok);
      if (k === "pendingAttachmentDeletionsEnc" && injectedPassCount < 5) {
        injectedPassCount += 1;
        // Inject a fresh concurrent attachment message into live Noah conversation during each WAL persist pass
        const extraSid = `9999999999999999999999999999000${injectedPassCount}`;
        const liveNoah = store.messages[String(noahContact.id)];
        if (liveNoah) {
          liveNoah.push({
            id: 90000 + injectedPassCount,
            contactId: noahContact.id,
            groupId: null,
            direction: "out",
            body: encodeAttachmentMessage({
              fileId: extraSid,
              storageId: extraSid,
              name: `noah-extra-${injectedPassCount}.bin`,
              mime: "application/octet-stream",
              size: 128,
              sha256: extraSid.repeat(2),
              totalChunks: 1,
            }),
            msgId: `r14_noah_extra_${injectedPassCount}`,
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: null,
            channel: "relay",
            createdAt: Date.now(),
          });
        }
      }
      return res;
    });
    await expect(store.deleteContact(noahContact.id)).rejects.toThrow(/未收敛/);
    injectConcurrentOnWalSpy.mockRestore();
    expect(mock.db.contacts.some((c) => c.id === noahContact.id)).toBe(true);
    const rawWalAfterNonConv = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    const arrWalAfterNonConv = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawWalAfterNonConv, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(arrWalAfterNonConv).toEqual([]);

    // 9i-iv (Round-14 Important 3 & 4): Incomplete v2 shards (transient read error OR missing/corrupt shard)
    //       MUST NEVER overwrite pendingAttachmentDeletionsEnc AND MUST BLOCK restoring unknown file_transfers checkpoints!
    const shardCk0Sid = "aaaa0000000000000000000000000001";
    const shardCk1Sid = "aaaa0000000000000000000000000002";
    await tauri.attachmentPutChunk(shardCk1Sid, 0, b64(new Uint8Array(64).fill(0x77)));
    const shardCk1Payload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        manifest: {
          v: 1,
          kind: "file-manifest",
          fileId: shardCk1Sid,
          name: "unknown-shard-checkpoint.bin",
          mime: "application/octet-stream",
          size: 128,
          sha256: shardCk1Sid.repeat(2),
          chunkSize: 64,
          totalChunks: 2,
          fileKeyB64: b64(generateFileKey()),
        },
        receivedIndices: [0],
        msgId: 998877,
        msgKey: String(bobContact.id),
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: shardCk1Sid,
      fileId: shardCk1Sid,
      senderFpr: normalizeFpr(bobKey.fingerprint),
      direction: "in",
      contactId: bobContact.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: shardCk1Payload,
      updatedAt: Date.now(),
    });
    const encV2Idx = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ v: 2, gen: 1, chunkCount: 2 }),
      "pending-att-deletions",
    );
    const encV2C0 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify([shardCk0Sid]), "pending-att-deletions");
    const encV2C1 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify([shardCk1Sid]), "pending-att-deletions");
    mock.db.settings.set("pendingAttachmentDeletionsEnc", encV2Idx);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg1_0", encV2C0);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg1_1", encV2C1);

    // Part A: Transient settingsGet error on shard 1 during unlock -> unknown checkpoint MUST NOT resurrect,
    //         index MUST NOT be overwritten; once settingsGet recovers, retry cleans shardCk1Sid & shrinks index to []!
    let blockShard1Read = true;
    const shardReadFailSpy = vi.spyOn(tauri, "settingsGet").mockImplementation(async (k) => {
      if (k === "pendingAttachmentDeletionsEnc_cg1_1" && blockShard1Read) {
        throw new Error("transient sqlite read error on shard 1");
      }
      return origSettingsGet(k);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(store.fileTransfers[shardCk1Sid]).toBeUndefined();
    expect(mock.db.settings.get("pendingAttachmentDeletionsEnc")).toBe(encV2Idx);

    blockShard1Read = false;
    await waitFor(
      async () => {
        expect(mock.db.fileTransfers.has(shardCk1Sid)).toBe(false);
        const shrunkIdx = JSON.parse(
          await pqSession.decryptLocalStringWithSession(
            null,
            mock.db.settings.get("pendingAttachmentDeletionsEnc")!,
            "pending-att-deletions",
            { allowLegacyPlaintext: false },
          ),
        ) as string[];
        expect(shrunkIdx).toEqual([]);
      },
      { timeout: 3000 },
    );
    shardReadFailSpy.mockRestore();

    // Part B: Missing/corrupt shard 1 during unlock -> MUST NOT overwrite v2 index AND MUST NOT resurrect unknown checkpoint!
    const shardCorruptSid = "bbbb0000000000000000000000000003";
    await tauri.fileTransferUpsert({
      storageId: shardCorruptSid,
      fileId: shardCorruptSid,
      senderFpr: normalizeFpr(bobKey.fingerprint),
      direction: "in",
      contactId: bobContact.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: shardCk1Payload,
      updatedAt: Date.now(),
    });
    const encV2Idx2 = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ v: 2, gen: 2, chunkCount: 2 }),
      "pending-att-deletions",
    );
    mock.db.settings.set("pendingAttachmentDeletionsEnc", encV2Idx2);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg2_0", encV2C0);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg2_1", "enc:v1:corrupted-ciphertext");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(store.fileTransfers[shardCorruptSid]).toBeUndefined();
    expect(mock.db.settings.get("pendingAttachmentDeletionsEnc")).toBe(encV2Idx2);
  }, 60000);

  it("Round-15 regressions (Critical + Important 1..4): defer legacy migration when decrypt incomplete, block deleting undecrypted target, settle WAL on relay disconnect + group tombstone ensureConverged, empty-index forced-reload fail-closed, and ooo_ checkpoint-only durable retry", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "Round15-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR15", email: "ar15@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (wsUrl: string, token: string, extraAuthOk?: Record<string, unknown>) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR15",
          nonce: `nr15_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    const origSettingsGet = tauri.settingsGet;
    const origSettingsSet = tauri.settingsSet;
    const origContactDeleteGuarded = tauri.contactDeleteGuarded;
    const origGroupDelete = tauri.groupDelete;
    const origFtDelete = tauri.fileTransferDelete;
    const origAttDel = tauri.attachmentDelete;
    const origDecryptBatch = pqSession.decryptLocalStringsBatchWithSession;
    const origDecryptSingle = pqSession.decryptLocalStringWithSession;

    // 9j-i & 9j-ii (Round-15 Critical + Important 1):
    //   - Legacy plaintext slot shared by Contact A (decrypts OK) and Contact B (decryption fails) ->
    //     unlock MUST DEFER legacy slot migration (leaving legacySharedSid intact on disk!).
    //   - Attempting to delete Contact B (whose own message failed decryption) MUST fail-closed (never empty-WAL delete!).
    const contactAKey = await pgp.generateIdentity({ name: "ConAR15", email: "ar15a@example.org", passphrase: pass });
    const contactBKey = await pgp.generateIdentity({ name: "ConBR15", email: "ar15b@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(contactAKey.fingerprint), contactAKey.publicKey);
    keyLookupMap.set(normalizeFpr(contactBKey.fingerprint), contactBKey.publicKey);
    let contactA!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let contactB!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      contactA = await store.addContactFromKey(contactAKey.publicKey, "ConAR15");
      contactB = await store.addContactFromKey(contactBKey.publicKey, "ConBR15");
    });
    const legacySharedSid = "eeee0000111122223333444455556666";
    const legacyPlainBytes = new Uint8Array(64).fill(0x7a);
    const legacySha = await sha256BytesHex(legacyPlainBytes);
    // Seed legacy plaintext attachment directly (neither attVerified nor attUnverified -> legacy: true!)
    mock.db.attFiles.set(legacySharedSid, legacyPlainBytes);
    const legacyBody = encodeAttachmentMessage({
      fileId: legacySharedSid,
      storageId: legacySharedSid,
      name: "legacy-shared.bin",
      mime: "application/octet-stream",
      size: legacyPlainBytes.byteLength,
      sha256: legacySha,
      totalChunks: 1,
    });
    const encLegacyA = await pqSession.encryptLocalStringWithSession(null, legacyBody, "msg");
    const encLegacyB = await pqSession.encryptLocalStringWithSession(null, legacyBody, "msg");
    const baseMsgId9j = Math.max(0, ...mock.db.messages.map((m) => m.id));
    mock.db.messages.push(
      {
        id: baseMsgId9j + 1,
        contactId: contactA.id,
        groupId: null,
        direction: "out",
        body: encLegacyA,
        msgId: "r15_legacy_a",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "relay",
        createdAt: Date.now(),
      },
      {
        id: baseMsgId9j + 2,
        contactId: contactB.id,
        groupId: null,
        direction: "out",
        body: encLegacyB,
        msgId: "r15_legacy_b",
        blocks: [],
        signatureOk: true,
        status: "sent",
        senderFpr: null,
        channel: "relay",
        createdAt: Date.now(),
      },
    );

    // Fail decryption ONLY for Contact B's message encLegacyB (Contact A decrypts cleanly!)
    const failOnlyBSpyBatch = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === encLegacyB)) throw new Error("corrupt row B in batch");
      return origDecryptBatch(h, items);
    });
    const failOnlyBSpySingle = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === encLegacyB && scope === "msg") throw new Error("corrupt row B single");
      return origDecryptSingle(h, stored, scope, opts);
    });

    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // 9j-i: Legacy plaintext slot MUST NOT have been migrated/deleted while Contact B failed decryption!
    expect((await tauri.attachmentInfo(legacySharedSid)).exists).toBe(true);
    expect((store.messages[String(contactA.id)] ?? []).some((m) => m.body.includes(legacySharedSid))).toBe(true);

    // 9j-ii: Deleting Contact B (whose own message is undecrypted) MUST fail-closed and preserve Contact B + slot!
    await expect(store.deleteContact(contactB.id)).rejects.toThrow(/未解密消息/);
    expect(mock.db.contacts.some((c) => c.id === contactB.id)).toBe(true);
    expect((await tauri.attachmentInfo(legacySharedSid)).exists).toBe(true);

    failOnlyBSpyBatch.mockRestore();
    failOnlyBSpySingle.mockRestore();
    // Clean re-unlock so subsequent scenarios run with clean reference index
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // 9j-iii (Round-15 Important 2):
    //   Part A: Relay disconnects mid-contactDeleteGuarded during pigeon-sync-contact delete ->
    //           local session STILL settles WAL, removes contact, and shreds attachment without leaking refcount!
    //   Part B: Group delete where a concurrent verified attachment arrives while settingsSet(tombstone) is in flight ->
    //           ensureConverged() captures it before groupDelete so immediate lock shreds it on next unlock!
    const contactCKey = await pgp.generateIdentity({ name: "ConCR15", email: "ar15c@example.org", passphrase: pass });
    const contactCFpr = normalizeFpr(contactCKey.fingerprint);
    keyLookupMap.set(contactCFpr, contactCKey.publicKey);
    let contactC!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      contactC = await store.addContactFromKey(contactCKey.publicKey, "ConCR15");
    });
    const { ws: wsC, bundle: myBundle } = await connectRelaySession("wss://relay-r15-c.example", "tok_r15_c", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const resC = await act(async () =>
      store.sendFile(
        { contact: contactC },
        { name: "r15-c-relay-drop.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x88) },
      ),
    );
    const sidC = resC.storageId!;
    const msgCTs = (store.messages[String(contactC.id)] ?? [])[0]!.createdAt;
    expect((await tauri.attachmentInfo(sidC)).exists).toBe(true);

    // Disconnect relay INSIDE contactDeleteGuarded right after DB commit!
    const dropRelayMidSyncDelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async (cid, opts) => {
      const r = await origContactDeleteGuarded(cid, opts);
      act(() => store.disconnectRelay());
      return r;
    });
    const syncDelC: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-contact",
      originDeviceId: "sib_dev_r15",
      action: "delete",
      fingerprint: contactCFpr,
      updatedAt: msgCTs + 5000,
    };
    const syncDelCMsgId = randomMsgId();
    const syncDelCSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(syncDelC),
      myFpr,
      [{ fpr: myFpr, bundle: myBundle }],
      { bundle: myBundle, ctx: { roomId: selfSyncRoomId(myFpr), msgId: syncDelCMsgId, recipients: [myFpr] } },
    );
    const syncDelCBlocks = splitMessageForNetwork(sealToBytes(syncDelCSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: syncDelCMsgId,
    }).map((b) => b.text);
    act(() => {
      wsC.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r15",
        msg_id: syncDelCMsgId,
        blocks: syncDelCBlocks,
        queue_id: 915,
      });
    });
    await waitFor(async () => {
      expect(store.contacts.some((c) => c.id === contactC.id)).toBe(false);
      expect((await tauri.attachmentInfo(sidC)).exists).toBe(false);
    });
    dropRelayMidSyncDelSpy.mockRestore();
    // WAL queue MUST be completely settled & empty (zero leaked preCommitted refcount!)
    await waitFor(async () => {
      const rawWalC = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
      const arrWalC = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, rawWalC, "pending-att-deletions", { allowLegacyPlaintext: false }),
      ) as string[];
      expect(arrWalC).toEqual([]);
    });

    // Part B: Group delete ensureConverged() captures verified attachment added during tombstone settingsSet!
    const { ws: wsGrp } = await connectRelaySession("wss://relay-r15-g.example", "tok_r15_g");
    const grpId = "grp_r15_converge";
    act(() => {
      wsGrp.emit({
        type: "group_state",
        group_id: grpId,
        name: "R15Group",
        creator: myFpr,
        members: [myFpr, normalizeFpr(contactAKey.fingerprint)],
      });
    });
    await waitFor(() => expect(store.groups.some((g) => g.id === grpId)).toBe(true));
    const grpObj = store.groups.find((g) => g.id === grpId)!;
    const grpInitRes = await act(async () =>
      store.sendFile(
        { group: grpObj },
        { name: "r15-grp-init.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x91) },
      ),
    );
    expect((await tauri.attachmentInfo(grpInitRes.storageId!)).exists).toBe(true);
    // Prepare a second verified attachment slot that gets injected into group messages DURING tombstone settingsSet
    const grpLateSid = "dddd555566667777888899990000aaaa";
    await tauri.attachmentPutChunk(grpLateSid, 0, b64(new Uint8Array(64).fill(0x92)));
    await tauri.attachmentAssemble(grpLateSid, 1);
    await tauri.attachmentMarkVerified(grpLateSid, {
      format: "pga2",
      plainSize: 64,
      sha256: grpLateSid.repeat(2),
      totalChunks: 1,
    });
    expect((await tauri.attachmentInfo(grpLateSid)).exists).toBe(true);
    // Round-16 Important A: groupDelete now commits tombstoneEntry atomically inside ONE DB transaction
    // (ZERO separate settingsSet("pigeon_sync_img_tombstones_v1") before groupDelete!), while preCommit captures late concurrent attachments!
    let injectedGrpLate = false;
    let separateTombSetBeforeGrpDel = false;
    const injectDuringGrpWalSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pigeon_sync_img_tombstones_v1") separateTombSetBeforeGrpDel = true;
      const r = await origSettingsSet(k, v, ep, tok);
      if (k === "pendingAttachmentDeletionsEnc" && !injectedGrpLate) {
        injectedGrpLate = true;
        const liveGrpList = store.messages[grpId];
        if (liveGrpList) {
          liveGrpList.push({
            id: 95150,
            contactId: null,
            groupId: grpId,
            direction: "out",
            body: encodeAttachmentMessage({
              fileId: grpLateSid,
              storageId: grpLateSid,
              name: "r15-grp-late.bin",
              mime: "application/octet-stream",
              size: 64,
              sha256: grpLateSid.repeat(2),
              totalChunks: 1,
            }),
            msgId: "r15_grp_late_msg",
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: null,
            channel: "relay",
            createdAt: Date.now(),
          });
        }
      }
      return r;
    });
    let receivedAtomicTombEntry: { key: string; value: string } | null | undefined;
    const lockInsideGrpDelSpy = vi.spyOn(tauri, "groupDelete").mockImplementationOnce(async (gid, ep, tok, tombEntry) => {
      receivedAtomicTombEntry = tombEntry;
      const r = await origGroupDelete(gid, ep, tok, tombEntry);
      act(() => store.lock());
      return r;
    });
    act(() => {
      wsGrp.emit({
        type: "group_state",
        group_id: grpId,
        name: "R15Group",
        creator: normalizeFpr(contactAKey.fingerprint),
        members: [normalizeFpr(contactAKey.fingerprint)],
      });
    });
    await waitFor(() => expect(store.unlocked).toBe(false));
    injectDuringGrpWalSpy.mockRestore();
    lockInsideGrpDelSpy.mockRestore();
    expect(injectedGrpLate).toBe(true);
    expect(separateTombSetBeforeGrpDel).toBe(false);
    expect(receivedAtomicTombEntry?.key).toBe("pigeon_sync_img_tombstones_v1");
    // Unlock MUST shred BOTH grpInitRes and grpLateSid (captured by WAL convergence before atomic groupDelete!)
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(grpInitRes.storageId!)).exists).toBe(false);
    expect((await tauri.attachmentInfo(grpLateSid)).exists).toBe(false);

    // 9j-iv (Round-15 Important 3): When pendingAttachmentDeletionsIncompleteRef is true, a forced reload returning null/empty
    //       index MUST fail-closed (NEVER clear incomplete flag, NEVER overwrite index or clear old chunks!)
    const keepChunk0Sid = "ffff1111000011110000111100001111";
    const encIdx15 = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({ v: 2, gen: 1, chunkCount: 2 }),
      "pending-att-deletions",
    );
    const encC0_15 = await pqSession.encryptLocalStringWithSession(null, JSON.stringify([keepChunk0Sid]), "pending-att-deletions");
    mock.db.settings.set("pendingAttachmentDeletionsEnc", encIdx15);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg1_0", encC0_15);
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg1_1", ""); // missing shard -> incomplete!

    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // Simulate transient empty/null index read during subsequent deleteContact -> MUST fail-closed & NOT wipe _cg1_0!
    const contactEmptyKey = await pgp.generateIdentity({ name: "ConEmpR15", email: "ar15e@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(contactEmptyKey.fingerprint), contactEmptyKey.publicKey);
    let contactEmpty!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      contactEmpty = await store.addContactFromKey(contactEmptyKey.publicKey, "ConEmpR15");
    });
    await connectRelaySession("wss://relay-r15-e.example", "tok_r15_e");
    await act(async () => {
      await store.sendFile(
        { contact: contactEmpty },
        { name: "r15-emp.bin", type: "application/octet-stream", data: new Uint8Array(256).fill(0x41) },
      );
    });
    const emptyIdxReadSpy = vi.spyOn(tauri, "settingsGet").mockImplementation(async (k) => {
      if (k === "pendingAttachmentDeletionsEnc") return null;
      return origSettingsGet(k);
    });
    await expect(store.deleteContact(contactEmpty.id)).rejects.toThrow(/无法持久化待删附件队列/);
    emptyIdxReadSpy.mockRestore();
    expect(mock.db.settings.get("pendingAttachmentDeletionsEnc")).toBe(encIdx15);
    expect(mock.db.settings.get("pendingAttachmentDeletionsEnc_cg1_0")).toBe(encC0_15);
    // Clean up synthetic broken v2 index before 9j-v
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");
    mock.db.settings.delete("pendingAttachmentDeletionsEnc_cg1_0");
    mock.db.settings.delete("pendingAttachmentDeletionsEnc_cg1_1");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // 9j-v (Round-15 Important 4): Failed ooo_ fileTransferDelete persists in pendingAttachmentDeletionsEnc,
    //      MUST NOT resurrect into nextOooMap on unlock, MUST NEVER call attachmentDelete on ooo_*,
    //      and MUST delete via fileTransferDelete on retry!
    const contactDKey = await pgp.generateIdentity({ name: "ConDR15", email: "ar15d@example.org", passphrase: pass });
    const contactDFpr = normalizeFpr(contactDKey.fingerprint);
    keyLookupMap.set(contactDFpr, contactDKey.publicKey);
    let contactD!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      contactD = await store.addContactFromKey(contactDKey.publicKey, "ConDR15");
    });
    const oooKeyHex = "abcdef0123456789abcdef0123456789";
    const oooSid = `ooo_${oooKeyHex}:0:112233445566`;
    const oooPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        oooKey: oooKeyHex,
        chunk: {
          v: 1,
          kind: "file-chunk",
          fileId: "1234567890abcdef1234567890abcdef",
          idx: 0,
          totalChunks: 2,
          nonceB64: b64(new Uint8Array(12).fill(1)),
          ctB64: b64(new Uint8Array(32).fill(2)),
        },
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: oooSid,
      fileId: "1234567890abcdef1234567890abcdef",
      senderFpr: contactDFpr,
      direction: "in",
      contactId: contactD.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: oooPayload,
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    let oooPhase: "delete" | "unlock" | "retry" = "delete";
    let oooDeleteFails = 0;
    let oooUnlockFails = 0;
    const attDelCalledForOoo: string[] = [];
    const watchAttDelSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid.startsWith("ooo_")) attDelCalledForOoo.push(sid);
      return origAttDel(sid, ep, tok);
    });
    const failOooFtDelSpy = vi.spyOn(tauri, "fileTransferDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === oooSid && oooPhase === "delete") {
        oooDeleteFails += 1;
        throw new Error("UnknownError: ooo delete busy");
      }
      if (sid === oooSid && oooPhase === "unlock") {
        oooUnlockFails += 1;
        throw new Error("未知错误：ooo 解锁删除重试");
      }
      return origFtDelete(sid, ep, tok);
    });
    await act(async () => {
      await store.deleteContact(contactD.id);
    });
    expect(oooDeleteFails).toBe(1);
    expect(mock.db.fileTransfers.has(oooSid)).toBe(true);
    const rawDelAfterOoo = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    const arrDelAfterOoo = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawDelAfterOoo, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(arrDelAfterOoo).toContain(oooSid);

    // Unlock while ooo delete still fails -> MUST NOT resurrect, MUST NOT call attachmentDelete(ooo_*), then retry cleans it!
    oooPhase = "unlock";
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(oooUnlockFails).toBeGreaterThanOrEqual(1);
    expect(attDelCalledForOoo).toEqual([]);
    expect(mock.db.fileTransfers.has(oooSid)).toBe(true);

    oooPhase = "retry";
    await waitFor(
      async () => {
        expect(mock.db.fileTransfers.has(oooSid)).toBe(false);
        const rawClearedOoo = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
        const arrClearedOoo = JSON.parse(
          await pqSession.decryptLocalStringWithSession(null, rawClearedOoo, "pending-att-deletions", { allowLegacyPlaintext: false }),
        ) as string[];
        expect(arrClearedOoo).not.toContain(oooSid);
      },
      { timeout: 3000 },
    );
    expect(attDelCalledForOoo).toEqual([]);
    failOooFtDelSpy.mockRestore();
    watchAttDelSpy.mockRestore();
  }, 60000);

  it("Round-16 regressions (Critical A/B + Important A/B/C): refresh keeps undecrypted guard + late sync-img preserves shared slot, pre-commit ooo_ lock preserves live chunks, atomic group tombstone rollback on failure, and online resume/sync-img defer without overwriting or early ACK", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );

    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));

    const pass = "Round16-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR16", email: "ar16@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (wsUrl: string, token: string, extraAuthOk?: Record<string, unknown>) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR16",
          nonce: `nr16_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    const origSettingsSet = tauri.settingsSet;
    const origDecryptBatch = pqSession.decryptLocalStringsBatchWithSession;
    const origDecryptSingle = pqSession.decryptLocalStringWithSession;

    // 9k-i (Round-16 Critical A):
    //   Part 1: store.refresh() when another contact's message fails decryption MUST retain undecrypted detection ->
    //           deleting a second contact pauses physical deletion instead of deleting a potentially shared slot!
    //   Part 2: Late sync-img chunk arriving for a deleted contact whose localStorageId is STILL referenced by a surviving contact
    //           MUST NOT delete the surviving shared verified disk slot!
    const bobKey = await pgp.generateIdentity({ name: "BobR16", email: "br16@example.org", passphrase: pass });
    const carolKey = await pgp.generateIdentity({ name: "CarolR16", email: "cr16@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(bobKey.fingerprint), bobKey.publicKey);
    keyLookupMap.set(normalizeFpr(carolKey.fingerprint), carolKey.publicKey);
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let carolContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "BobR16");
      carolContact = await store.addContactFromKey(carolKey.publicKey, "CarolR16");
    });
    const { ws: wsR16, bundle: myBundle } = await connectRelaySession("wss://relay-r16-1.example", "tok_r16_1", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const bobRes = await act(async () =>
      store.sendFile(
        { contact: bobContact },
        { name: "r16-shared-bob.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x31) },
      ),
    );
    const sharedSid = bobRes.storageId!;
    const bobAttMsg = (store.messages[String(bobContact.id)] ?? []).find((m) => m.body.includes(sharedSid))!;
    const bobEncRow = mock.db.messages.find((m) => m.id === bobAttMsg.id)!;
    // Give Carol a copy referencing the same verified sharedSid
    mock.db.messages.push({
      id: Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: carolContact.id,
      groupId: null,
      direction: "out",
      body: await pqSession.encryptLocalStringWithSession(null, bobAttMsg.body, "msg"),
      msgId: "r16_carol_shared_copy",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    // Force Bob's message to fail decryption during store.refresh()!
    const failBobOnRefreshBatch = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === bobEncRow.body)) throw new Error("refresh batch decrypt fail on bob");
      return origDecryptBatch(h, items);
    });
    const failBobOnRefreshSingle = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === bobEncRow.body && scope === "msg") throw new Error("refresh single decrypt fail on bob");
      return origDecryptSingle(h, stored, scope, opts);
    });
    await act(async () => {
      await store.refresh();
    });
    // Delete Carol while Bob's message is undecrypted after refresh() -> physical delete MUST be paused so sharedSid survives!
    await act(async () => {
      await store.deleteContact(carolContact.id);
    });
    failBobOnRefreshBatch.mockRestore();
    failBobOnRefreshSingle.mockRestore();
    expect((await tauri.attachmentInfo(sharedSid)).exists).toBe(true);
    // Clean refresh so Bob's message decrypts cleanly again -> MUST ALSO prune sharedSid from pendingAttachmentDeletionsEnc!
    await act(async () => {
      await store.refresh();
    });
    const rawDelAfterCleanRefresh = mock.db.settings.get("pendingAttachmentDeletionsEnc");
    if (rawDelAfterCleanRefresh) {
      const arrAfterRefresh = JSON.parse(
        await pqSession.decryptLocalStringWithSession(null, rawDelAfterCleanRefresh, "pending-att-deletions", { allowLegacyPlaintext: false }),
      ) as string[];
      expect(arrAfterRefresh).not.toContain(sharedSid);
    }

    // Part 2: Seed a sync-receiving checkpoint owned by a DELETED contactId (99999) whose localStorageId === sharedSid (referenced by Bob!)
    const syncImgPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        kind: "sync-image",
        originDeviceId: "sib_dev_r16",
        fileId: sharedSid,
        localStorageId: sharedSid,
        fileKeyB64: b64(generateFileKey()),
        meta: {
          fileId: sharedSid,
          name: "r16-shared-bob.bin",
          mime: "image/png",
          size: 512,
          sha256: sharedSid.repeat(2),
          totalChunks: 2,
          chunkSize: 256,
        },
        receivedChunks: [0],
        peerFpr: normalizeFpr(carolKey.fingerprint),
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: sharedSid,
      fileId: sharedSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: 99999, // owner already deleted!
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: syncImgPayload,
      updatedAt: Date.now(),
    });
    // Emit a late sync-img chunk for that dead contactId -> restoreSyncImageCheckpoint MUST decrypt the checkpoint
    // (NOT short-circuit on stale pendingAttachmentDeletionsRef!), detect dead owner, and preserve Bob's sharedSid verified slot!
    const ftListCallsBeforeLate = vi.spyOn(tauri, "fileTransferList");
    const decryptFtSpyLate = vi.spyOn(pqSession, "decryptLocalStringWithSession");
    const attDelSpyLate = vi.spyOn(tauri, "attachmentDelete");
    const lateChunkPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "sib_dev_r16",
      fileId: sharedSid,
      storageKey: sharedSid,
      idx: 1,
      totalChunks: 2,
      fileSha256: sharedSid.repeat(2),
      nonceB64: b64(new Uint8Array(24).fill(5)),
      ctB64: b64(new Uint8Array(32).fill(6)),
    };
    const lateChunkMsgId = randomMsgId();
    const lateChunkSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(lateChunkPayload),
      myFpr,
      [{ fpr: myFpr, bundle: myBundle }],
      { bundle: myBundle, ctx: { roomId: selfSyncRoomId(myFpr), msgId: lateChunkMsgId, recipients: [myFpr] } },
    );
    const lateChunkBlocks = splitMessageForNetwork(sealToBytes(lateChunkSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: lateChunkMsgId,
    }).map((b) => b.text);
    act(() => {
      wsR16.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r16",
        msg_id: lateChunkMsgId,
        blocks: lateChunkBlocks,
        queue_id: 9161,
      });
    });
    await waitFor(() =>
      expect(wsR16.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && (f.ids as number[]).includes(9161))).toBe(true),
    );
    expect(ftListCallsBeforeLate).toHaveBeenCalled();
    expect(decryptFtSpyLate).toHaveBeenCalledWith(null, syncImgPayload, "file-transfer", expect.anything());
    expect(attDelSpyLate).not.toHaveBeenCalledWith(sharedSid, expect.anything(), expect.anything());
    ftListCallsBeforeLate.mockRestore();
    decryptFtSpyLate.mockRestore();
    attDelSpyLate.mockRestore();
    expect((await tauri.attachmentInfo(sharedSid)).exists).toBe(true);
    // Clean synthetic sync-receiving row
    mock.db.fileTransfers.delete(sharedSid);
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");

    // 9k-ii (Round-16 Critical B): Pre-commit WAL for ooo_ interrupted BEFORE DB delete (lock before contactDeleteGuarded) ->
    //       persisted as owner-tagged "wal:c:<id>:ooo_...", unlock verifies owner STILL alive in SQLite,
    //       PRESERVES live conversation's ooo_ checkpoint (NOT deleted!), and prunes aborted WAL cleanly!
    const daveKey = await pgp.generateIdentity({ name: "DaveR16", email: "dr16@example.org", passphrase: pass });
    const daveFpr = normalizeFpr(daveKey.fingerprint);
    keyLookupMap.set(daveFpr, daveKey.publicKey);
    let daveContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      daveContact = await store.addContactFromKey(daveKey.publicKey, "DaveR16");
    });
    const liveOooKey = "11112222333344445555666677778888";
    const liveOooSid = `ooo_${liveOooKey}:0:aabbccddeeff`;
    const liveOooPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        oooKey: liveOooKey,
        chunk: {
          v: 1,
          kind: "pigeon-file-chunk",
          fileId: "fedcba9876543210fedcba9876543210",
          idx: 0,
          totalChunks: 2,
          nonceB64: b64(new Uint8Array(24).fill(3)),
          ctB64: b64(new Uint8Array(32).fill(4)),
        },
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: liveOooSid,
      fileId: "fedcba9876543210fedcba9876543210",
      senderFpr: daveFpr,
      direction: "in",
      contactId: daveContact.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: liveOooPayload,
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // Lock BEFORE contactDeleteGuarded executes (right after WAL pre-commit succeeds!)
    const lockBeforeDbDeleteSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      act(() => store.lock());
      throw new Error("locked before contactDeleteGuarded commit");
    });
    await expect(store.deleteContact(daveContact.id)).rejects.toThrow();
    lockBeforeDbDeleteSpy.mockRestore();
    await waitFor(() => expect(store.unlocked).toBe(false));
    // Verify owner-tagged WAL was persisted on disk before lock!
    expect(mock.db.contacts.some((c) => c.id === daveContact.id)).toBe(true);
    const rawPreCommitWal = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    expect(rawPreCommitWal).toBeTruthy();

    // Unlock -> Dave STILL exists in SQLite -> aborted WAL MUST be pruned and liveOooSid MUST survive intact!
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(mock.db.fileTransfers.has(liveOooSid)).toBe(true);
    await waitFor(async () => {
      const prunedWal = JSON.parse(
        await pqSession.decryptLocalStringWithSession(
          null,
          mock.db.settings.get("pendingAttachmentDeletionsEnc")!,
          "pending-att-deletions",
          { allowLegacyPlaintext: false },
        ),
      ) as string[];
      expect(prunedWal).toEqual([]);
    });

    // 9k-iii (Round-16 Important A): Group delete failure (both groupDelete error AND pass-2 WAL failure)
    //        MUST leave ZERO orphaned group tombstone in pigeon_sync_img_tombstones_v1!
    const { ws: wsGrp16 } = await connectRelaySession("wss://relay-r16-grp.example", "tok_r16_grp");
    const grp16Id = "grp_r16_atomic_rollback";
    act(() => {
      wsGrp16.emit({
        type: "group_state",
        group_id: grp16Id,
        name: "R16AtomicGrp",
        creator: myFpr,
        members: [myFpr, normalizeFpr(bobKey.fingerprint)],
      });
    });
    await waitFor(() => expect(store.groups.some((g) => g.id === grp16Id)).toBe(true));
    const grp16Obj = store.groups.find((g) => g.id === grp16Id)!;
    const grp16AttRes = await act(async () =>
      store.sendFile(
        { group: grp16Obj },
        { name: "r16-grp-rollback.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x71) },
      ),
    );
    const grp16Sid = grp16AttRes.storageId!;
    mock.db.settings.delete("pigeon_sync_img_tombstones_v1");

    // Part A (real groupDelete rejection): inject tauri.groupDelete failure -> MUST roll back WAL AND leave ZERO tombstone!
    const failGroupDeleteSpy = vi
      .spyOn(tauri, "groupDelete")
      .mockRejectedValueOnce(new Error("simulated group_delete db failure"));
    act(() => {
      wsGrp16.emit({
        type: "group_state",
        group_id: grp16Id,
        name: "R16AtomicGrp",
        creator: normalizeFpr(bobKey.fingerprint),
        members: [normalizeFpr(bobKey.fingerprint)],
      });
    });
    await waitFor(() => expect(failGroupDeleteSpy).toHaveBeenCalledTimes(1));
    await waitFor(async () => {
      const walRaw = mock.db.settings.get("pendingAttachmentDeletionsEnc");
      if (walRaw) {
        const walArr = JSON.parse(
          await pqSession.decryptLocalStringWithSession(null, walRaw, "pending-att-deletions", { allowLegacyPlaintext: false }),
        ) as string[];
        expect(walArr).toEqual([]);
      }
    });
    failGroupDeleteSpy.mockRestore();
    expect(mock.db.groups.some((g) => g.id === grp16Id)).toBe(true);
    expect(mock.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeUndefined();
    expect((await tauri.attachmentInfo(grp16Sid)).exists).toBe(true);

    // Part B: Fail pass-2 WAL write (after injecting a concurrent attachment during pass-1 WAL write) ->
    // MUST roll back pass-1 WAL AND leave ZERO tombstone in pigeon_sync_img_tombstones_v1!
    let grpWalWrites = 0;
    const failPass2GrpWalSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeletionsEnc") {
        grpWalWrites += 1;
        if (grpWalWrites === 1) {
          const r = await origSettingsSet(k, v, ep, tok);
          const extraSid = "77776666555544443333222211110000";
          store.messages[grp16Id]?.push({
            id: 96161,
            contactId: null,
            groupId: grp16Id,
            direction: "out",
            body: encodeAttachmentMessage({
              fileId: extraSid,
              storageId: extraSid,
              name: "r16-grp-pass2.bin",
              mime: "application/octet-stream",
              size: 64,
              sha256: extraSid.repeat(2),
              totalChunks: 1,
            }),
            msgId: "r16_grp_pass2_msg",
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: null,
            channel: "relay",
            createdAt: Date.now(),
          });
          return r;
        }
        if (grpWalWrites === 2) {
          throw new Error("pass-2 WAL persist failed");
        }
      }
      return origSettingsSet(k, v, ep, tok);
    });
    act(() => {
      wsGrp16.emit({
        type: "group_state",
        group_id: grp16Id,
        name: "R16AtomicGrp",
        creator: normalizeFpr(bobKey.fingerprint),
        members: [normalizeFpr(bobKey.fingerprint)],
      });
    });
    await waitFor(() => expect(grpWalWrites).toBeGreaterThanOrEqual(2));
    await new Promise((r) => setTimeout(r, 60));
    failPass2GrpWalSpy.mockRestore();
    expect(mock.db.groups.some((g) => g.id === grp16Id)).toBe(true);
    expect(mock.db.settings.get("pigeon_sync_img_tombstones_v1")).toBeUndefined();
    expect((await tauri.attachmentInfo(grp16Sid)).exists).toBe(true);

    // 9k-iv (Round-16 Important B & C):
    //   Part 1: Duplicate file-manifest arriving while pendingAttachmentDeletionsIncompleteRef is true
    //           MUST defer without overwriting persisted receivedIndices:[0] with empty []!
    //   Part 2: Incoming sync-img-chunk arriving while contact delete is paused BEFORE DB commit (only preCommitted!)
    //           MUST NOT early-ACK & discard the chunk!
    const dupFileId = "abcdefabcdefabcdefabcdefabcdef01";
    const dupSha = dupFileId.repeat(2);
    const dupStorageId = deriveLocalStorageId(daveFpr, dupFileId, {
      conversationKey: `c:${daveContact.id}`,
      manifestSha256: dupSha,
    });
    const dupManifest = {
      v: 1 as const,
      kind: "pigeon-file-manifest" as const,
      fileId: dupFileId,
      name: "r16-dup-progress.bin",
      mime: "application/octet-stream",
      size: 2048,
      sha256: dupSha,
      chunkSize: 1024,
      totalChunks: 2,
      fileKeyB64: b64(generateFileKey()),
    };
    const dupMsgId = "r16_dup_manifest_mid";
    const dupDescBody = encodeAttachmentMessage({
      fileId: dupFileId,
      storageId: dupStorageId,
      name: dupManifest.name,
      mime: dupManifest.mime,
      size: dupManifest.size,
      sha256: dupManifest.sha256,
      totalChunks: 2,
    });
    const dupDbMsgId = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: dupDbMsgId,
      contactId: daveContact.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(null, dupDescBody, "msg"),
      msgId: dupMsgId,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: daveFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    const dupCheckpointPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        manifest: dupManifest,
        receivedIndices: [0],
        msgId: dupDbMsgId,
        msgKey: String(daveContact.id),
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: dupStorageId,
      fileId: dupFileId,
      senderFpr: daveFpr,
      direction: "in",
      contactId: daveContact.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: dupCheckpointPayload,
      updatedAt: Date.now(),
    });
    // Set an incomplete v2 deletion index so unlock enters pendingAttachmentDeletionsIncompleteRef = true!
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify({ v: 2, gen: 9, chunkCount: 2 }), "pending-att-deletions"),
    );
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg9_0", await pqSession.encryptLocalStringWithSession(null, JSON.stringify([]), "pending-att-deletions"));
    mock.db.settings.set("pendingAttachmentDeletionsEnc_cg9_1", "");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // Import duplicate manifest block signed by Dave -> MUST NOT overwrite receivedIndices:[0] with []!
    const dupPlainText = JSON.stringify(dupManifest);
    const dupCipherBytes = await pgp.encryptAndSignWithKey(
      dupPlainText,
      store.identity!.publicKey,
      daveKey.privateKey,
      pass,
    );
    const dupBlocks = splitMessage(dupCipherBytes, { msgId: dupMsgId }).map((b) => b.text).join("\n\n");
    const dupReport = await act(async () => store.receivePaste(dupBlocks, daveContact.id));
    expect(dupReport.errors.length).toBeGreaterThan(0);
    expect(dupReport.duplicates).toBe(0);
    expect(dupReport.addedCount).toBe(0);
    const ftAfterDup = mock.db.fileTransfers.get(dupStorageId)!;
    const decAfterDup = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, ftAfterDup.payload, "file-transfer", { allowLegacyPlaintext: false }),
    ) as { receivedIndices: number[] };
    expect(decAfterDup.receivedIndices).toEqual([0]);

    // Clean broken v2 index for Part 2
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");
    mock.db.settings.delete("pendingAttachmentDeletionsEnc_cg9_0");
    mock.db.settings.delete("pendingAttachmentDeletionsEnc_cg9_1");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    // Part 2: sync-img-chunk arriving while Dave's contactDeleteGuarded is paused (preCommitted ONLY!) MUST NOT early-ACK!
    const { ws: wsSync16, bundle: bundle16 } = await connectRelaySession("wss://relay-r16-sync.example", "tok_r16_sync", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const preCommitImgSid = "9090909090909090909090909090abcd";
    const preCommitFtPayload = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        kind: "sync-image",
        originDeviceId: "sib_dev_r16_pre",
        fileId: preCommitImgSid,
        localStorageId: preCommitImgSid,
        fileKeyB64: b64(generateFileKey()),
        meta: {
          fileId: preCommitImgSid,
          name: "precommit-img.png",
          mime: "image/png",
          size: 64,
          sha256: preCommitImgSid.repeat(2),
          totalChunks: 2,
          chunkSize: 32,
        },
        receivedChunks: [0],
        peerFpr: daveFpr,
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: preCommitImgSid,
      fileId: preCommitImgSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: daveContact.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: preCommitFtPayload,
      updatedAt: Date.now(),
    });
    let releaseDaveDelete!: () => void;
    let daveDeletePaused = false;
    const pauseDaveDelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      daveDeletePaused = true;
      await new Promise<void>((resolve) => {
        releaseDaveDelete = resolve;
      });
      throw new Error("aborted before commit");
    });
    const daveDelPromise = store.deleteContact(daveContact.id).catch(() => {});
    await waitFor(() => expect(daveDeletePaused).toBe(true));

    // Now preCommitImgSid is ONLY preCommitted (not committed!) -> emit sync-img-chunk -> MUST NOT early-ACK queue_id 9162!
    const preChunkPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "sib_dev_r16_pre",
      fileId: preCommitImgSid,
      storageKey: preCommitImgSid,
      idx: 1,
      totalChunks: 2,
      fileSha256: preCommitImgSid.repeat(2),
      nonceB64: b64(new Uint8Array(24).fill(7)),
      ctB64: b64(new Uint8Array(32).fill(8)),
    };
    const preChunkMsgId = randomMsgId();
    const preChunkSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(preChunkPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle16 }],
      { bundle: bundle16, ctx: { roomId: selfSyncRoomId(myFpr), msgId: preChunkMsgId, recipients: [myFpr] } },
    );
    const preChunkBlocks = splitMessageForNetwork(sealToBytes(preChunkSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: preChunkMsgId,
    }).map((b) => b.text);
    const dispatchSpy16 = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    const relayAckSpy16 = vi.spyOn(RelayClient.prototype, "ack");
    act(() => {
      wsSync16.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r16_pre",
        msg_id: preChunkMsgId,
        blocks: preChunkBlocks,
        queue_id: 9162,
      });
    });
    await waitFor(() => expect(dispatchSpy16).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchSpy16.mock.results[0].value;
    });
    dispatchSpy16.mockRestore();
    const acked9162ViaClient = relayAckSpy16.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9162));
    relayAckSpy16.mockRestore();
    expect(acked9162ViaClient).toBe(false);
    expect(wsSync16.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && (f.ids as number[]).includes(9162))).toBe(false);
    expect(mock.db.fileTransfers.has(preCommitImgSid)).toBe(true);
    releaseDaveDelete();
    await daveDelPromise;
    pauseDaveDelSpy.mockRestore();
    expect(mock.db.contacts.some((c) => c.id === daveContact.id)).toBe(true);
    expect(mock.db.fileTransfers.has(preCommitImgSid)).toBe(true);
  }, 60000);

  it("Round-17 regressions (Critical A/B + Important B/C): per-item decrypt check in retry, cross-conv ooo_ isolation, post-await WAL convergence, checkpoint read error defer, and finalize reconnect ACK guard", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round17-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR17", email: "ar17@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (wsUrl: string, token: string, extraAuthOk?: Record<string, unknown>) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR17",
          nonce: `nr17_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };
    const origDecryptBatch = pqSession.decryptLocalStringsBatchWithSession;
    const origDecryptSingle = pqSession.decryptLocalStringWithSession;
    const origAttDel = tauri.attachmentDelete;
    const origFtList = tauri.fileTransferList;
    const origFtDel = tauri.fileTransferDelete;
    const origContactDelGuarded = tauri.contactDeleteGuarded;

    // 9l-i (R17-1 Critical A): Per-item decrypt check inside drainPendingAttachmentDeletions
    //       If refresh() makes a surviving contact's message undecrypted WHILE item-1 attachmentDelete is awaiting,
    //       item-2 (shared slot) MUST NOT be deleted!
    const bobKey = await pgp.generateIdentity({ name: "BobR17", email: "br17@example.org", passphrase: pass });
    const carolKey = await pgp.generateIdentity({ name: "CarolR17", email: "cr17@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(bobKey.fingerprint), bobKey.publicKey);
    keyLookupMap.set(normalizeFpr(carolKey.fingerprint), carolKey.publicKey);
    let bobContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let carolContact!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bobContact = await store.addContactFromKey(bobKey.publicKey, "BobR17");
      carolContact = await store.addContactFromKey(carolKey.publicKey, "CarolR17");
    });
    const { ws: wsR17, bundle: bundleR17 } = await connectRelaySession("wss://relay-r17.example", "tok_r17", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const bobFileRes = await act(async () =>
      store.sendFile(
        { contact: bobContact },
        { name: "r17-shared-bob.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x51) },
      ),
    );
    const bobMsgRow = mock.db.messages.find((m) => m.contactId === bobContact.id)!;
    void carolContact;
    void bobFileRes;
    // Seed [orphanSid1, sidGuard] in pendingAttachmentDeletionsEnc so background retry processes item-1 (orphanSid1) then item-2 (sidGuard)
    const orphanSid1 = "12121212121212121212121212120001";
    const encOrphan1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, orphanSid1, 0, new Uint8Array(32).fill(1), 1);
    await tauri.attachmentPutChunk(orphanSid1, 0, b64(encOrphan1));
    await tauri.attachmentAssemble(orphanSid1, 1);
    await tauri.attachmentMarkVerified(orphanSid1, { format: "pga2", plainSize: 32, sha256: sha256BytesHex(new Uint8Array(32).fill(1)), totalChunks: 1 });
    const sidGuard = "12121212121212121212121212120002";
    const encGuard = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidGuard, 0, new Uint8Array(32).fill(2), 1);
    await tauri.attachmentPutChunk(sidGuard, 0, b64(encGuard));
    await tauri.attachmentAssemble(sidGuard, 1);
    await tauri.attachmentMarkVerified(sidGuard, { format: "pga2", plainSize: 32, sha256: sha256BytesHex(new Uint8Array(32).fill(2)), totalChunks: 1 });
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([orphanSid1, sidGuard]), "pending-att-deletions"),
    );
    let unlockPhase17 = true;
    let pausedOnOrphan1 = false;
    let releaseOrphan1!: () => void;
    const retryPauseSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (unlockPhase17 && (sid === orphanSid1 || sid === sidGuard)) {
        throw new Error("temporary io err on unlock");
      }
      if (!unlockPhase17 && sid === orphanSid1 && !pausedOnOrphan1) {
        pausedOnOrphan1 = true;
        await new Promise<void>((resolve) => {
          releaseOrphan1 = resolve;
        });
      }
      return origAttDel(sid, ep, tok);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    unlockPhase17 = false;
    await waitFor(() => expect(pausedOnOrphan1).toBe(true), { timeout: 3000 });
    // While retry loop is paused inside item-1 (orphanSid1), make Bob's message undecrypted via refresh()!
    const failBob17Batch = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === bobMsgRow.body)) throw new Error("mid-retry decrypt fail");
      return origDecryptBatch(h, items);
    });
    const failBob17Single = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === bobMsgRow.body && scope === "msg") throw new Error("mid-retry single decrypt fail");
      return origDecryptSingle(h, stored, scope, opts);
    });
    await act(async () => {
      await store.refresh();
    });
    releaseOrphan1();
    await waitFor(async () => {
      expect((await tauri.attachmentInfo(orphanSid1)).exists).toBe(false);
    });
    await new Promise((r) => setTimeout(r, 30));
    // Item-2 (sidGuard) MUST NOT have been deleted because mid-loop refresh() left Bob undecrypted!
    expect((await tauri.attachmentInfo(sidGuard)).exists).toBe(true);
    failBob17Batch.mockRestore();
    failBob17Single.mockRestore();
    retryPauseSpy.mockRestore();
    // Clean up sidGuard and restore Bob decryption cleanly
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");
    await act(async () => {
      await store.refresh();
    });

    // 9l-ii (R17-2 Critical B): Cross-conversation ooo_ chunk with the SAME fileId as Contact A's deleted file
    //       MUST NOT be added to Contact A's WAL or deleted when deleting Contact A!
    const sameFileId = "f0f0f0f0f0f0f0f0f0f0f0f0f0f09999";
    const aliceAKey = await pgp.generateIdentity({ name: "ConAR17", email: "car17@example.org", passphrase: pass });
    const aliceBKey = await pgp.generateIdentity({ name: "ConBR17", email: "cbr17@example.org", passphrase: pass });
    const fprA = normalizeFpr(aliceAKey.fingerprint);
    const fprB = normalizeFpr(aliceBKey.fingerprint);
    keyLookupMap.set(fprA, aliceAKey.publicKey);
    keyLookupMap.set(fprB, aliceBKey.publicKey);
    let conA!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let conB!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conA = await store.addContactFromKey(aliceAKey.publicKey, "ConAR17");
      conB = await store.addContactFromKey(aliceBKey.publicKey, "ConBR17");
    });
    const sidConA = deriveLocalStorageId(fprA, sameFileId, { conversationKey: `c:${conA.id}`, manifestSha256: sameFileId.repeat(2) });
    mock.db.messages.push({
      id: Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: conA.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: sameFileId,
          storageId: sidConA,
          name: "conA-same-fileid.bin",
          mime: "application/octet-stream",
          size: 1024,
          sha256: sameFileId.repeat(2),
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: "r17_cona_same_fid",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: fprA,
      channel: "relay",
      createdAt: Date.now(),
    });
    const oooKeyB = deriveLocalStorageId(fprB, sameFileId, { conversationKey: `c:${conB.id}` });
    const oooSidB = `ooo_${oooKeyB}:0:deadbeef1234`;
    await tauri.fileTransferUpsert({
      storageId: oooSidB,
      fileId: sameFileId, // SAME fileId as Contact A's attachment, owned by LIVE Contact B!
      senderFpr: fprB,
      direction: "in",
      contactId: conB.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          oooKey: oooKeyB,
          chunk: {
            v: 1,
            kind: "pigeon-file-chunk",
            fileId: sameFileId,
            idx: 0,
            totalChunks: 2,
            nonceB64: b64(new Uint8Array(24).fill(9)),
            ctB64: b64(new Uint8Array(32).fill(8)),
          },
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    await act(async () => {
      await store.refresh();
    });
    await act(async () => {
      await store.deleteContact(conA.id);
    });
    // Contact B's live ACKed ooo_ chunk MUST survive untouched!
    expect(mock.db.fileTransfers.has(oooSidB)).toBe(true);

    // 9l-iii (R17-3 Critical B): New verified attachment arriving DURING preCommit's fileTransferList() scan
    //        MUST be captured by post-await synchronous collectCandidatesNow() so lock right after DB delete shreds it on unlock!
    await connectRelaySession("wss://relay-r17-c.example", "tok_r17_c");
    const conCKey = await pgp.generateIdentity({ name: "ConCR17", email: "ccr17@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(conCKey.fingerprint), conCKey.publicKey);
    let conC!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conC = await store.addContactFromKey(conCKey.publicKey, "ConCR17");
    });
    let ftCallsConC = 0;
    let releasePreCommitFt!: () => void;
    let preCommitFtPaused = false;
    const pausePreCommitFtSpy = vi.spyOn(tauri, "fileTransferList").mockImplementation(async () => {
      ftCallsConC += 1;
      // 1st call is collectSyncImageTombstoneKeys, 2nd call is inside preCommitPendingDeletionsForConversation's collectCandidatesAsync!
      if (ftCallsConC === 2 && !preCommitFtPaused) {
        preCommitFtPaused = true;
        await new Promise<void>((resolve) => {
          releasePreCommitFt = resolve;
        });
      }
      return origFtList();
    });
    const lockRightAfterConCDel = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async (cid, opts) => {
      const res = await origContactDelGuarded(cid, opts);
      act(() => store.lock());
      return res;
    });
    const delConCPromise = store.deleteContact(conC.id).catch(() => {});
    await waitFor(() => expect(preCommitFtPaused).toBe(true));
    // While preCommit's fileTransferList() is awaiting, send a new verified file to conC!
    const concurrentConCRes = await act(async () =>
      store.sendFile(
        { contact: conC },
        { name: "r17-late-concurrent.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x66) },
      ),
    );
    const lateConCSid = concurrentConCRes.storageId!;
    expect((await tauri.attachmentInfo(lateConCSid)).exists).toBe(true);
    releasePreCommitFt();
    await delConCPromise;
    pausePreCommitFtSpy.mockRestore();
    lockRightAfterConCDel.mockRestore();
    await waitFor(() => expect(store.unlocked).toBe(false));
    // Unlock -> lateConCSid MUST have been recorded in WAL before contactDeleteGuarded and shredded on unlock!
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect((await tauri.attachmentInfo(lateConCSid)).exists).toBe(false);

    // 9l-iv (R17-4 Important B): Duplicate manifest checkpoint read error (fileTransferList throws)
    //       MUST defer without overwriting persisted receivedIndices:[0] with []!
    const dupFid17 = "abababababababababababababab0017";
    const dupSha17 = dupFid17.repeat(2);
    const dupSid17 = deriveLocalStorageId(fprB, dupFid17, { conversationKey: `c:${conB.id}`, manifestSha256: dupSha17 });
    const dupMan17 = {
      v: 1 as const,
      kind: "pigeon-file-manifest" as const,
      fileId: dupFid17,
      name: "r17-readerr-preserve.bin",
      mime: "application/octet-stream",
      size: 2048,
      sha256: dupSha17,
      chunkSize: 1024,
      totalChunks: 2,
      fileKeyB64: b64(generateFileKey()),
    };
    const dupMid17 = "r17_dup_readerr_mid";
    const dupDbId17 = Math.max(0, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: dupDbId17,
      contactId: conB.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: dupFid17,
          storageId: dupSid17,
          name: dupMan17.name,
          mime: dupMan17.mime,
          size: dupMan17.size,
          sha256: dupMan17.sha256,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: dupMid17,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: fprB,
      channel: "relay",
      createdAt: Date.now(),
    });
    await tauri.fileTransferUpsert({
      storageId: dupSid17,
      fileId: dupFid17,
      senderFpr: fprB,
      direction: "in",
      contactId: conB.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({ manifest: dupMan17, receivedIndices: [0], msgId: dupDbId17, msgKey: String(conB.id) }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    await act(async () => {
      await store.refresh();
    });
    const dupCipher17 = await pgp.encryptAndSignWithKey(JSON.stringify(dupMan17), store.identity!.publicKey, aliceBKey.privateKey, pass);
    const dupBlocks17 = splitMessage(dupCipher17, { msgId: dupMid17 }).map((b) => b.text).join("\n\n");
    const failFtListReadSpy = vi.spyOn(tauri, "fileTransferList").mockRejectedValueOnce(new Error("transient sqlite read error"));
    const dupRep17 = await act(async () => store.receivePaste(dupBlocks17, conB.id));
    failFtListReadSpy.mockRestore();
    expect(dupRep17.errors.length).toBeGreaterThan(0);
    expect(dupRep17.addedCount).toBe(0);
    expect(dupRep17.duplicates).toBe(0);
    const decDupAfterErr = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(dupSid17)!.payload, "file-transfer", { allowLegacyPlaintext: false }),
    ) as { receivedIndices: number[] };
    expect(decDupAfterErr.receivedIndices).toEqual([0]);

    // 9l-v (R17-6 Important C): Reconnect/disconnect during final fileTransferDelete inside finalizeSyncImageChunk
    //       MUST NOT emit ACK on the stale/disconnected relay client!
    const { ws: wsR17Ack, bundle: bundleR17Ack } = await connectRelaySession("wss://relay-r17-ack.example", "tok_r17_ack", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const finSid = "abababababababababababababab9917";
    const finKey = generateFileKey();
    const finPlain = new Uint8Array(64).fill(0x42);
    const finSha = sha256BytesHex(finPlain);
    const encFinChunk = encryptFileChunk({
      fileKey: finKey,
      fileId: finSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: finSha,
      plaintext: finPlain,
    });
    // Round-20 Minor + Important (I6): 建立真实带 syncOriginDeviceId 的父同步附件消息，
    // 兼顾验证 completed_chunk_keys_v1 命中与索引失效后父消息严格同源兜底！
    const finParentDesc = encodeAttachmentMessage({
      fileId: finSid,
      storageId: finSid,
      name: "fin.png",
      mime: "image/png",
      size: finPlain.byteLength,
      sha256: finSha,
      totalChunks: 1,
      syncedFromOtherDevice: true,
      syncOriginDeviceId: "sib_dev_r17_fin",
    });
    const finParentEnc = await pqSession.encryptLocalStringWithSession(null, finParentDesc, "msg");
    await tauri.messageAdd({
      contactId: conB.id,
      groupId: null,
      direction: "out",
      body: finParentEnc,
      msgId: "r17_fin_parent_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    await act(async () => {
      await store.refresh();
    });
    await tauri.fileTransferUpsert({
      storageId: finSid,
      fileId: finSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: conB.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          kind: "sync-image",
          originDeviceId: "sib_dev_r17_fin",
          fileId: finSid,
          localStorageId: finSid,
          fileKeyB64: b64(finKey),
          meta: { fileId: finSid, name: "fin.png", mime: "image/png", size: finPlain.byteLength, sha256: finSha, totalChunks: 1 },
          receivedChunks: [],
          peerFpr: fprB,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    let droppedDuringFtDel = false;
    const dropWsOnFtDelSpy = vi.spyOn(tauri, "fileTransferDelete").mockImplementation(async (sid, ep, tok) => {
      const r = await origFtDel(sid, ep, tok);
      if (sid === finSid && !droppedDuringFtDel) {
        droppedDuringFtDel = true;
        act(() => store.disconnectRelay());
      }
      return r;
    });
    const finChunkPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "sib_dev_r17_fin",
      fileId: finSid,
      storageKey: finSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: finSha,
      nonceB64: encFinChunk.nonceB64,
      ctB64: encFinChunk.ctB64,
    };
    const finMsgId = randomMsgId();
    const finSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(finChunkPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundleR17Ack }],
      { bundle: bundleR17Ack, ctx: { roomId: selfSyncRoomId(myFpr), msgId: finMsgId, recipients: [myFpr] } },
    );
    const finBlocks = splitMessageForNetwork(sealToBytes(finSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: finMsgId,
    }).map((b) => b.text);
    const dispatchSpy17 = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    const relayAckSpy17 = vi.spyOn(RelayClient.prototype, "ack");
    act(() => {
      wsR17Ack.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r17_fin",
        msg_id: finMsgId,
        blocks: finBlocks,
        queue_id: 9179,
      });
    });
    await waitFor(() => expect(dispatchSpy17).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchSpy17.mock.results[0].value;
    });
    dispatchSpy17.mockRestore();
    expect(droppedDuringFtDel).toBe(true);
    dropWsOnFtDelSpy.mockRestore();
    void wsR17;
    void bundleR17;
    const acked9179ViaClient = relayAckSpy17.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9179));
    relayAckSpy17.mockRestore();
    expect(acked9179ViaClient).toBe(false);
    expect(wsR17Ack.sent.some((f) => f.type === "ack" && Array.isArray(f.ids) && (f.ids as number[]).includes(9179))).toBe(false);
    expect((await tauri.attachmentInfo(finSid)).verified).toBe(true);

    // Round-18/19/20 Important 5 & 6 + Minor: Even after lock/unlock + reconnect on a fresh relay socket,
    // re-delivering the exact same final chunk from the SAME originDeviceId with exact totalChunks MUST find
    // verified completion evidence and immediately call RelayClient.ack([9180]), whereas a spoofed origin MUST NOT ACK!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const { ws: wsR17Ack2 } = await connectRelaySession("wss://relay-r17-ack.example", "tok_r17_ack_2", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const relayAckSpy17Replay = vi.spyOn(RelayClient.prototype, "ack");
    // Spoofed originDeviceId MUST NOT match completion evidence OR parent message fallback and MUST NOT ACK!
    const spoofedPayload: SyncPayload = { ...finChunkPayload, originDeviceId: "spoofed_other_dev" };
    const spoofedMid = randomMsgId();
    const spoofedSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(spoofedPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundleR17Ack }],
      { bundle: bundleR17Ack, ctx: { roomId: selfSyncRoomId(myFpr), msgId: spoofedMid, recipients: [myFpr] } },
    );
    const spoofedBlocks = splitMessageForNetwork(sealToBytes(spoofedSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: spoofedMid,
    }).map((b) => b.text);
    const dispatchSpoofSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      wsR17Ack2.emit({
        type: "sync_message",
        from_device_id: "spoofed_other_dev",
        msg_id: spoofedMid,
        blocks: spoofedBlocks,
        queue_id: 9181,
      });
    });
    await waitFor(() => expect(dispatchSpoofSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchSpoofSpy.mock.results[0].value;
    });
    dispatchSpoofSpy.mockRestore();
    expect(relayAckSpy17Replay.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9181))).toBe(false);

    // Even when completed_chunk_keys_v1 is evicted/cleared, parent-message fallback MUST still reject spoofed origin
    // and accept matching syncOriginDeviceId!
    mock.db.settings.delete("completed_chunk_keys_v1");
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const { ws: wsR17Ack3 } = await connectRelaySession("wss://relay-r17-ack.example", "tok_r17_ack_3", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const dispatchFallbackSpoofSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      wsR17Ack3.emit({
        type: "sync_message",
        from_device_id: "spoofed_other_dev",
        msg_id: spoofedMid,
        blocks: spoofedBlocks,
        queue_id: 9182,
      });
    });
    await waitFor(() => expect(dispatchFallbackSpoofSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchFallbackSpoofSpy.mock.results[0].value;
    });
    dispatchFallbackSpoofSpy.mockRestore();
    expect(relayAckSpy17Replay.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9182))).toBe(false);

    const dispatchValidFallbackSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      wsR17Ack3.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r17_fin",
        msg_id: finMsgId,
        blocks: finBlocks,
        queue_id: 9180,
      });
    });
    await waitFor(() => expect(dispatchValidFallbackSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchValidFallbackSpy.mock.results[0].value;
    });
    dispatchValidFallbackSpy.mockRestore();
    expect(relayAckSpy17Replay.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9180))).toBe(true);

    // An originless legacy parent message (syncedFromOtherDevice: true WITHOUT syncOriginDeviceId) MUST NOT ACK!
    const originlessDesc = encodeAttachmentMessage({
      fileId: finSid,
      storageId: finSid,
      name: "fin.png",
      mime: "image/png",
      size: finPlain.byteLength,
      sha256: finSha,
      totalChunks: 1,
      syncedFromOtherDevice: true,
    });
    const parentRow17 = mock.db.messages.find((m) => m.msgId === "r17_fin_parent_msg")!;
    parentRow17.body = await pqSession.encryptLocalStringWithSession(null, originlessDesc, "msg");
    await act(async () => {
      await store.refresh();
    });
    const dispatchOriginlessSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      wsR17Ack3.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r17_fin",
        msg_id: finMsgId,
        blocks: finBlocks,
        queue_id: 9183,
      });
    });
    await waitFor(() => expect(dispatchOriginlessSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchOriginlessSpy.mock.results[0].value;
    });
    dispatchOriginlessSpy.mockRestore();
    expect(relayAckSpy17Replay.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9183))).toBe(false);
    relayAckSpy17Replay.mockRestore();
  }, 60000);

  it("Round-18 regressions (Critical + Important 1..4): stale refresh version guard preserves deleted contact & pending deletion, scoped tracker prune preserves undecrypted contact's queued route, undecrypted duplicate manifest defers, post-encrypt OOO WAL guard, and sync-img checkpoint read error defers without overwriting receivedChunks", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round18-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "AliceR18", email: "ar18@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      onSend?: (ws: FakeRelaySocket, frame: Record<string, unknown>) => void,
      extraAuthOk?: Record<string, unknown>,
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data);
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          if (onSend) onSend(ws, frame);
          else ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR18",
          nonce: `nr18_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() => expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true));
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(extraAuthOk ?? {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    const origPartialList = tauri.partialList;
    const origAttDel = tauri.attachmentDelete;
    const origDecryptBatch = pqSession.decryptLocalStringsBatchWithSession;
    const origDecryptSingle = pqSession.decryptLocalStringWithSession;
    const origEncryptSingle = pqSession.encryptLocalStringWithSession;

    // 9m-i (R18-Critical): Stale refresh() paused in partialList() while Contact X is deleted & attachmentDelete fails
    //       MUST be discarded instead of resurrecting Contact X or pruning sidX from pendingAttachmentDeletionsEnc!
    const conXKey = await pgp.generateIdentity({ name: "ConXR18", email: "cxr18@example.org", passphrase: pass });
    keyLookupMap.set(normalizeFpr(conXKey.fingerprint), conXKey.publicKey);
    let conX!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conX = await store.addContactFromKey(conXKey.publicKey, "ConXR18");
    });
    const { ws: wsR18, bundle: bundleR18 } = await connectRelaySession(
      "wss://relay-r18.example",
      "tok_r18",
      undefined,
      { device_sync_enabled: true, device_count: 2 },
    );
    const resX = await act(async () =>
      store.sendFile(
        { contact: conX },
        { name: "r18-stale-refresh.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x11) },
      ),
    );
    const sidX = resX.storageId!;

    let releaseStaleRefresh!: () => void;
    let staleRefreshPaused = false;
    const pauseRefreshSpy = vi.spyOn(tauri, "partialList").mockImplementationOnce(async () => {
      staleRefreshPaused = true;
      await new Promise<void>((resolve) => {
        releaseStaleRefresh = resolve;
      });
      return origPartialList();
    });
    const staleRefreshPromise = store.refresh();
    await waitFor(() => expect(staleRefreshPaused).toBe(true));

    // While stale refresh() is paused (holding old snapshot with conX + sidX), delete conX with attachmentDelete failing!
    const failDelXSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === sidX) throw new Error("io fail deleting sidX");
      return origAttDel(sid, ep, tok);
    });
    await act(async () => {
      await store.deleteContact(conX.id);
    });
    expect(store.contacts.some((c) => c.id === conX.id)).toBe(false);
    // Release stale refresh() -> MUST NOT resurrect conX or prune sidX from pendingAttachmentDeletionsEnc!
    releaseStaleRefresh();
    await act(async () => {
      await staleRefreshPromise;
    });
    pauseRefreshSpy.mockRestore();
    failDelXSpy.mockRestore();
    expect(store.contacts.some((c) => c.id === conX.id)).toBe(false);
    const rawDelAfterStaleRefresh = mock.db.settings.get("pendingAttachmentDeletionsEnc")!;
    const arrAfterStaleRefresh = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawDelAfterStaleRefresh, "pending-att-deletions", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(arrAfterStaleRefresh).toContain(sidX);
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");

    // 9m-ii (R18-Important-1): Scoped tracker prune when another contact (Bob) is undecrypted
    //       Deleting Carol (who shares sharedSid with Bob's queued multi-packet message) MUST NOT delete Bob's queued tracker!
    const bob18Key = await pgp.generateIdentity({ name: "BobR18", email: "br18@example.org", passphrase: pass });
    const carol18Key = await pgp.generateIdentity({ name: "CarolR18", email: "cr18@example.org", passphrase: pass });
    const bob18Fpr = normalizeFpr(bob18Key.fingerprint);
    keyLookupMap.set(bob18Fpr, bob18Key.publicKey);
    keyLookupMap.set(normalizeFpr(carol18Key.fingerprint), carol18Key.publicKey);
    let bob18!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    let carol18!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      bob18 = await store.addContactFromKey(bob18Key.publicKey, "BobR18");
      carol18 = await store.addContactFromKey(carol18Key.publicKey, "CarolR18");
    });
    const bobQueuedMsgIds: string[] = [];
    const { ws: wsQueued18 } = await connectRelaySession(
      "wss://relay-r18-q.example",
      "tok_r18_q",
      (ws, frame) => {
        bobQueuedMsgIds.push(String(frame.msg_id));
        ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true });
      },
    );
    const bobQueuedRes = await act(async () =>
      store.sendFile(
        { contact: bob18 },
        { name: "r18-bob-queued.bin", type: "application/octet-stream", data: new Uint8Array(1024).fill(0x22) },
      ),
    );
    const sharedQueuedSid = bobQueuedRes.storageId!;
    expect(bobQueuedMsgIds).toHaveLength(2);
    const bobQueuedRow = mock.db.messages.find((m) => m.contactId === bob18.id)!;
    const bobQueuedPlainBody = (store.messages[String(bob18.id)] ?? []).find((m) => m.id === bobQueuedRow.id)!.body;
    // Give Carol a distinct ciphertext copy referencing the exact same storageId (so Bob fails decrypt while Carol decrypts cleanly!)
    mock.db.messages.push({
      id: Math.max(100_000, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: carol18.id,
      groupId: null,
      direction: "out",
      body: await pqSession.encryptLocalStringWithSession(null, bobQueuedPlainBody, "msg"),
      msgId: "r18_carol_shared_q",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    // Refresh with Bob's message failing decryption (Carol decrypts cleanly!)
    const failBob18Batch = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === bobQueuedRow.body)) throw new Error("bob18 decrypt fail");
      return origDecryptBatch(h, items);
    });
    const failBob18Single = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === bobQueuedRow.body && scope === "msg") throw new Error("bob18 single decrypt fail");
      return origDecryptSingle(h, stored, scope, opts);
    });
    await act(async () => {
      await store.refresh();
    });
    // Delete Carol while Bob is undecrypted -> MUST NOT clear Bob's queued tracker for sharedQueuedSid!
    await act(async () => {
      await store.deleteContact(carol18.id);
    });
    // Emit delivered ONLY for Bob's manifest packet (packet 0 of 2) -> Bob's message MUST remain "queued", NOT upgraded to "sent"!
    act(() => {
      wsQueued18.emit({ type: "delivered", msg_id: bobQueuedMsgIds[0], to: bob18Fpr });
    });
    await new Promise((r) => setTimeout(r, 25));
    expect(mock.db.messages.find((m) => m.id === bobQueuedRow.id)?.status).toBe("queued");

    // 9m-iii (R18-Important-2): While Bob is STILL undecrypted and sharedQueuedSid is in pendingAttachmentDeletionsRef,
    //        a duplicate incoming file manifest for a pending-deletion checkpoint MUST defer (NOT early-ACK as duplicate!)
    const dup18Fid = "cdcdcdcdcdcdcdcdcdcdcdcdcdcd0018";
    const dup18Sha = dup18Fid.repeat(2);
    const dup18Sid = deriveLocalStorageId(bob18Fpr, dup18Fid, { conversationKey: `c:${bob18.id}`, manifestSha256: dup18Sha });
    const dup18Man = {
      v: 1 as const,
      kind: "pigeon-file-manifest" as const,
      fileId: dup18Fid,
      name: "r18-undec-dup.bin",
      mime: "application/octet-stream",
      size: 2048,
      sha256: dup18Sha,
      chunkSize: 1024,
      totalChunks: 2,
      fileKeyB64: b64(generateFileKey()),
    };
    const dup18Mid = "r18_undec_dup_mid";
    const dup18DbId = Math.max(100_000, ...mock.db.messages.map((m) => m.id)) + 1;
    const dup18EncBody = await pqSession.encryptLocalStringWithSession(
      null,
      encodeAttachmentMessage({
        fileId: dup18Fid,
        storageId: dup18Sid,
        name: dup18Man.name,
        mime: dup18Man.mime,
        size: dup18Man.size,
        sha256: dup18Man.sha256,
        totalChunks: 2,
      }),
      "msg",
    );
    mock.db.messages.push({
      id: dup18DbId,
      contactId: bob18.id,
      groupId: null,
      direction: "in",
      body: dup18EncBody,
      msgId: dup18Mid,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: bob18Fpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    await tauri.fileTransferUpsert({
      storageId: dup18Sid,
      fileId: dup18Fid,
      senderFpr: bob18Fpr,
      direction: "in",
      contactId: bob18.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({ manifest: dup18Man, receivedIndices: [0], msgId: dup18DbId, msgKey: String(bob18.id) }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    // Fail decryption on dup18EncBody as well so dup18Sid stays in pendingAttachmentDeletionsRef after unlock
    failBob18Batch.mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === bobQueuedRow.body || it.stored === dup18EncBody)) throw new Error("bob18+dup18 decrypt fail");
      return origDecryptBatch(h, items);
    });
    failBob18Single.mockImplementation(async (h, stored, scope, opts) => {
      if ((stored === bobQueuedRow.body || stored === dup18EncBody) && scope === "msg") throw new Error("bob18+dup18 single decrypt fail");
      return origDecryptSingle(h, stored, scope, opts);
    });
    // Ensure dup18Sid is in pendingAttachmentDeletionsRef while dup18DbId is undecrypted (simulate via unlock)
    mock.db.settings.set(
      "pendingAttachmentDeletionsEnc",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([dup18Sid]), "pending-att-deletions"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const dup18Cipher = await pgp.encryptAndSignWithKey(JSON.stringify(dup18Man), store.identity!.publicKey, bob18Key.privateKey, pass);
    const dup18Blocks = splitMessage(dup18Cipher, { msgId: dup18Mid }).map((b) => b.text).join("\n\n");
    const dup18Report = await act(async () => store.receivePaste(dup18Blocks, bob18.id));
    expect(dup18Report.errors.length).toBeGreaterThan(0);
    expect(dup18Report.duplicates).toBe(0);
    expect(dup18Report.addedCount).toBe(0);

    // Restore clean Bob decryption for remaining checks
    failBob18Batch.mockRestore();
    failBob18Single.mockRestore();
    mock.db.settings.delete("pendingAttachmentDeletionsEnc");
    await act(async () => {
      await store.refresh();
    });

    // 9m-iv (R18-Important-3): OOO chunk paused during encryption while target contact enters pre-commit WAL
    //       MUST abort right after encryption without calling fileTransferUpsert!
    const ooo18Fid = "efefefefefefefefefefefefefef0018";
    const ooo18ChunkPayload = {
      v: 1 as const,
      kind: "pigeon-file-chunk" as const,
      fileId: ooo18Fid,
      idx: 0,
      totalChunks: 2,
      nonceB64: b64(new Uint8Array(24).fill(4)),
      ctB64: b64(new Uint8Array(32).fill(5)),
    };
    const ooo18Cipher = await pgp.encryptAndSignWithKey(JSON.stringify(ooo18ChunkPayload), store.identity!.publicKey, bob18Key.privateKey, pass);
    const ooo18Blocks = splitMessage(ooo18Cipher, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n");
    let releaseOooEnc!: () => void;
    let oooEncPaused = false;
    const pauseOooEncSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, text, scope) => {
      if (scope === "file-transfer" && text.includes(ooo18Fid) && !oooEncPaused) {
        oooEncPaused = true;
        await new Promise<void>((resolve) => {
          releaseOooEnc = resolve;
        });
      }
      return origEncryptSingle(h, text, scope);
    });
    const oooPastePromise = store.receivePaste(ooo18Blocks, bob18.id);
    await waitFor(() => expect(oooEncPaused).toBe(true));

    // Seed an existing oooKey marker so bob18's deleteContact pre-commits the oooKey WAL while paused before DB delete!
    const ooo18Key = deriveLocalStorageId(bob18Fpr, ooo18Fid, { conversationKey: `c:${bob18.id}` });
    await tauri.fileTransferUpsert({
      storageId: `ooo_${ooo18Key}`,
      fileId: ooo18Fid,
      senderFpr: bob18Fpr,
      direction: "in",
      contactId: bob18.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: await origEncryptSingle(null, JSON.stringify({ oooKey: ooo18Key, chunk: ooo18ChunkPayload }), "file-transfer"),
      updatedAt: Date.now(),
    });
    let releaseBob18Del!: () => void;
    let bob18DelPaused = false;
    const pauseBob18DelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      bob18DelPaused = true;
      await new Promise<void>((resolve) => {
        releaseBob18Del = resolve;
      });
      throw new Error("abort bob18 delete");
    });
    const bob18DelPromise = store.deleteContact(bob18.id).catch(() => {});
    await waitFor(() => expect(bob18DelPaused).toBe(true));

    const ftUpsertSpy18 = vi.spyOn(tauri, "fileTransferUpsert");
    releaseOooEnc();
    const ooo18Rep = await act(async () => oooPastePromise);
    pauseOooEncSpy.mockRestore();
    expect(ooo18Rep.errors.length).toBeGreaterThan(0);
    expect(ooo18Rep.addedCount).toBe(0);
    expect(ftUpsertSpy18).not.toHaveBeenCalled();
    ftUpsertSpy18.mockRestore();
    releaseBob18Del();
    await bob18DelPromise;
    pauseBob18DelSpy.mockRestore();

    // 9m-v (R18-Important-4): Incoming pigeon-sync-out-attachment when fileTransferList() throws
    //       MUST return "deferred" (NOT undefined!), preserving existing receivedChunks:[0] and NOT ACKing!
    const { ws: wsSync18, bundle: bundleSync18 } = await connectRelaySession(
      "wss://relay-r18-sync.example",
      "tok_r18_sync",
      undefined,
      { device_sync_enabled: true, device_count: 2 },
    );
    const sync18Fid = "19191919191919191919191919190018";
    const sync18Sid = deriveLocalStorageId(myFpr, sync18Fid, { conversationKey: `c:${bob18.id}` });
    const sync18Sha = sync18Fid.repeat(2);
    const sync18Key = generateFileKey();
    await tauri.fileTransferUpsert({
      storageId: sync18Sid,
      fileId: sync18Fid,
      senderFpr: myFpr,
      direction: "out",
      contactId: bob18.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          kind: "sync-image",
          originDeviceId: "sib_dev_r18",
          fileId: sync18Fid,
          localStorageId: sync18Sid,
          fileKeyB64: b64(sync18Key),
          meta: { fileId: sync18Fid, name: "r18-sync.png", mime: "image/png", size: 128, sha256: sync18Sha, totalChunks: 2 },
          receivedChunks: [0],
          peerFpr: bob18Fpr,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const syncOutPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "sib_dev_r18",
      targetType: "dm",
      peerFpr: bob18Fpr,
      msgId: randomMsgId(),
      createdAt: Date.now(),
      hasInlineImageSync: true,
      fileKeyB64: b64(sync18Key),
      attachment: {
        fileId: sync18Fid,
        name: "r18-sync.png",
        mime: "image/png",
        size: 128,
        sha256: sync18Sha,
        totalChunks: 2,
      },
    };
    const syncOutMsgId = randomMsgId();
    const syncOutSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(syncOutPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundleSync18 }],
      { bundle: bundleSync18, ctx: { roomId: selfSyncRoomId(myFpr), msgId: syncOutMsgId, recipients: [myFpr] } },
    );
    const syncOutBlocks = splitMessageForNetwork(sealToBytes(syncOutSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: syncOutMsgId,
    }).map((b) => b.text);
    const failFtListSync18Spy = vi.spyOn(tauri, "fileTransferList").mockRejectedValueOnce(new Error("sqlite busy"));
    const dispatchSpy18 = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    const relayAckSpy18 = vi.spyOn(RelayClient.prototype, "ack");
    act(() => {
      wsSync18.emit({
        type: "sync_message",
        from_device_id: "sib_dev_r18",
        msg_id: syncOutMsgId,
        blocks: syncOutBlocks,
        queue_id: 9185,
      });
    });
    await waitFor(() => expect(dispatchSpy18).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispatchSpy18.mock.results[0].value;
    });
    dispatchSpy18.mockRestore();
    expect(failFtListSync18Spy).toHaveBeenCalledTimes(1);
    failFtListSync18Spy.mockRestore();
    const acked9185 = relayAckSpy18.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9185));
    relayAckSpy18.mockRestore();
    void wsR18;
    void bundleR18;
    expect(acked9185).toBe(false);
    const decSync18After = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(sync18Sid)!.payload, "file-transfer", { allowLegacyPlaintext: false }),
    ) as { receivedChunks: number[] };
    expect(decSync18After.receivedChunks).toEqual([0]);

    // 9m-vi (Round-19 Critical 1 & Important 4):
    //   1) First-ever OOO chunk (NO prior WAL entry!) arriving while target contact is paused in pre-commit/delete
    //      MUST be blocked by conversation-level deletingConversationOwnersRef!
    //   2) If an OOO upsert already wrote to DB and ONLY uncommitted WAL became active during upsert (NOT DB commit),
    //      it MUST NOT delete the same-key OOO row (preserving any concurrent already-ACKed row when delete rolls back)!
    const conCleanKey = await pgp.generateIdentity({ name: "ConCleanR19", email: "ccr19@example.org", passphrase: pass });
    const conCleanFpr = normalizeFpr(conCleanKey.fingerprint);
    keyLookupMap.set(conCleanFpr, conCleanKey.publicKey);
    let conClean!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conClean = await store.addContactFromKey(conCleanKey.publicKey, "ConCleanR19");
    });
    let releaseCleanDel!: () => void;
    let cleanDelPaused = false;
    const pauseCleanDelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      cleanDelPaused = true;
      await new Promise<void>((resolve) => {
        releaseCleanDel = resolve;
      });
      throw new Error("rollback clean delete");
    });
    const cleanDelPromise = store.deleteContact(conClean.id).catch(() => {});
    await waitFor(() => expect(cleanDelPaused).toBe(true));

    // Brand-new first OOO chunk for conClean (zero prior WAL entries!) -> blocked by deletingConversationOwnersRef!
    const firstOooFid = "54545454545454545454545454540019";
    const firstOooChunk = {
      v: 1 as const,
      kind: "pigeon-file-chunk" as const,
      fileId: firstOooFid,
      idx: 0,
      totalChunks: 2,
      nonceB64: b64(new Uint8Array(24).fill(6)),
      ctB64: b64(new Uint8Array(32).fill(7)),
    };
    const firstOooCipher = await pgp.encryptAndSignWithKey(JSON.stringify(firstOooChunk), store.identity!.publicKey, conCleanKey.privateKey, pass);
    const firstOooBlocks = splitMessage(firstOooCipher, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n");
    const firstOooRep = await act(async () => store.receivePaste(firstOooBlocks, conClean.id));
    expect(firstOooRep.errors.length).toBeGreaterThan(0);
    expect(firstOooRep.addedCount).toBe(0);
    releaseCleanDel();
    await cleanDelPromise;
    pauseCleanDelSpy.mockRestore();

    // Now test post-upsert uncommitted WAL conflict: pause OOO right inside fileTransferUpsert,
    // enter pre-commit WAL (paused before DB commit), release upsert -> MUST NOT call fileTransferDelete on the OOO row!
    const origFtUpsert19 = tauri.fileTransferUpsert;
    let releaseUpsert19!: () => void;
    let upsert19Paused = false;
    const pauseUpsert19Spy = vi.spyOn(tauri, "fileTransferUpsert").mockImplementationOnce(async (rec, ep, tok) => {
      const r = await origFtUpsert19(rec, ep, tok);
      upsert19Paused = true;
      await new Promise<void>((resolve) => {
        releaseUpsert19 = resolve;
      });
      return r;
    });
    const postUpsertOooPromise = store.receivePaste(firstOooBlocks, conClean.id);
    await waitFor(() => expect(upsert19Paused).toBe(true));
    let releaseCleanDel2!: () => void;
    let cleanDel2Paused = false;
    const pauseCleanDelSpy2 = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      cleanDel2Paused = true;
      await new Promise<void>((resolve) => {
        releaseCleanDel2 = resolve;
      });
      throw new Error("rollback clean delete 2");
    });
    const cleanDel2Promise = store.deleteContact(conClean.id).catch(() => {});
    await waitFor(() => expect(cleanDel2Paused).toBe(true));
    const ftDelSpy19 = vi.spyOn(tauri, "fileTransferDelete");
    releaseUpsert19();
    const postUpsertRep = await act(async () => postUpsertOooPromise);
    pauseUpsert19Spy.mockRestore();
    expect(postUpsertRep.errors.length).toBeGreaterThan(0);
    expect(ftDelSpy19).not.toHaveBeenCalled();
    ftDelSpy19.mockRestore();
    releaseCleanDel2();
    await cleanDel2Promise;
    pauseCleanDelSpy2.mockRestore();

    // 9m-vii (Round-19 Important 2): Untracked queued message whose body is still encrypted (undecrypted!)
    //        MUST NOT be upgraded to "sent" on a single delivered receipt!
    const undecQueuedMid = "r19_undec_queued_mid";
    const undecQueuedId = Math.max(100_000, ...mock.db.messages.map((m) => m.id)) + 1;
    const undecQueuedBody = await pqSession.encryptLocalStringWithSession(null, "secret-maybe-attachment", "msg");
    mock.db.messages.push({
      id: undecQueuedId,
      contactId: conClean.id,
      groupId: null,
      direction: "out",
      body: undecQueuedBody,
      msgId: undecQueuedMid,
      blocks: [],
      signatureOk: true,
      status: "queued",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    const failUndecQBatch = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === undecQueuedBody)) throw new Error("undec queued batch fail");
      return origDecryptBatch(h, items);
    });
    const failUndecQSingle = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === undecQueuedBody && scope === "msg") throw new Error("undec queued single fail");
      return origDecryptSingle(h, stored, scope, opts);
    });
    await act(async () => {
      await store.refresh();
    });
    act(() => {
      wsSync18.emit({ type: "delivered", msg_id: undecQueuedMid, to: conCleanFpr });
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(mock.db.messages.find((m) => m.id === undecQueuedId)?.status).toBe("queued");

    // 9m-viii (Round-19 Critical 2): retryMessage replacing an old failed attachment whose storageId is shared with an
    //         UNDECRYPTED surviving contact MUST defer deletion (NOT call attachmentDelete directly!), preserving the slot!
    const retryRes19 = await act(async () =>
      store.sendFile(
        { contact: conClean },
        { name: "r19-retry-shared.bin", type: "application/octet-stream", data: new Uint8Array(512).fill(0x55) },
      ),
    );
    const oldSharedSid19 = retryRes19.storageId!;
    const oldFailedMsg19 = (store.messages[String(conClean.id)] ?? []).find((m) => m.body.includes(oldSharedSid19))!;
    // Mark old message as failed (so retryMessage is allowed) while undecQueuedBody on conClean (or bob18) stays undecrypted!
    const bobCopyEnc19 = await pqSession.encryptLocalStringWithSession(null, oldFailedMsg19.body, "msg");
    mock.db.messages.push({
      id: Math.max(100_000, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: bob18.id,
      groupId: null,
      direction: "out",
      body: bobCopyEnc19,
      msgId: "r19_bob_undec_shared_copy",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: null,
      channel: "relay",
      createdAt: Date.now(),
    });
    const oldRow19 = mock.db.messages.find((m) => m.id === oldFailedMsg19.id)!;
    oldRow19.status = "failed";
    failUndecQBatch.mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === undecQueuedBody || it.stored === bobCopyEnc19)) throw new Error("undec batch fail 19");
      return origDecryptBatch(h, items);
    });
    failUndecQSingle.mockImplementation(async (h, stored, scope, opts) => {
      if ((stored === undecQueuedBody || stored === bobCopyEnc19) && scope === "msg") throw new Error("undec single fail 19");
      return origDecryptSingle(h, stored, scope, opts);
    });
    await act(async () => {
      await store.refresh();
    });
    const retryMsgArg19 = (store.messages[String(conClean.id)] ?? []).find((m) => m.id === oldFailedMsg19.id)!;
    expect(retryMsgArg19.status).toBe("failed");
    const attDelRetrySpy19 = vi.spyOn(tauri, "attachmentDelete");
    await act(async () => {
      await store.retryMessage(retryMsgArg19);
    });
    expect(attDelRetrySpy19).not.toHaveBeenCalledWith(oldSharedSid19, expect.anything(), expect.anything());
    attDelRetrySpy19.mockRestore();
    expect((await tauri.attachmentInfo(oldSharedSid19)).exists).toBe(true);
    failUndecQBatch.mockRestore();
    failUndecQSingle.mockRestore();
  }, 60000);

  it("Round-20 regressions (Critical I1 + Important C2/I4/I6): session-bound room/import rollbacks, retryMessage WAL pre-commit before messageDelete, deletingConversationOwnersRef isolation & atomic delete-event handoff, serialized completed_chunk_keys_v1 & unlock sync-img completion evidence", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    const roomUrl20 = "https://room-r20-guard.example";
    const roomGroupId20 = stableGroupIdForRoomUrl(roomUrl20);
    const mockRoomFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/join-status")) {
        return new Response(
          JSON.stringify({ ok: true, status: "approved", fingerprint: "self", room_name: "R20 Approved Room" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockRoomFetch}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round20-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR20", email: "owner20@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      opts?: { device_sync_enabled?: boolean; device_count?: number },
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data) as Record<string, unknown>;
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        } else if (frame.type === "sync_send" && typeof frame.msg_id === "string") {
          ws.emit({ type: "sync_ack", msg_id: frame.msg_id, delivered: 1, queued: 0 });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR20",
          nonce: `nr20_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(opts?.device_sync_enabled ? { device_sync_enabled: true, device_count: opts.device_count ?? 2 } : {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    // 9n-i (Critical I1 + Important I1):
    //   Part 1: checkRoomApprovalStatus pauses right after tauri.groupUpsert creates roomGroupId20;
    //           session locks & unlocks (new write token/epoch, simulating profile switch with same roomGroupId20 & a real message);
    //           releasing the old approval poll MUST NOT call tauri.groupDelete and MUST preserve the group & its messages!
    const epPending20 = {
      id: "ep_r20_pending",
      url: roomUrl20,
      secret: "sec20",
      mode: "group" as const,
      name: "R20 Room",
      transport: "http" as const,
      contactId: null,
      groupId: null,
      expectedPeerFpr: null,
      approvalStatus: "pending" as const,
      approvalReason: null,
      pendingToken: "ptok_r20",
      pendingNote: null,
      revision: 1,
      wasApproved: false,
      createdAt: Date.now(),
    };
    mock.db.settings.set(
      "roomEndpoints",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([epPending20]), "endpoints"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.roomEndpoints.some((e) => e.id === epPending20.id)).toBe(true));

    const origListByGroup20 = tauri.messagesListByGroup;
    let releaseApprovalList!: () => void;
    let approvalListPaused = false;
    const pauseApprovalListSpy = vi.spyOn(tauri, "messagesListByGroup").mockImplementationOnce(async (gid) => {
      if (gid === roomGroupId20) {
        approvalListPaused = true;
        await new Promise<void>((resolve) => {
          releaseApprovalList = resolve;
        });
      }
      return origListByGroup20(gid);
    });
    const approvalPromise = store.checkRoomApprovalStatus(epPending20.id);
    await waitFor(() => expect(approvalListPaused).toBe(true));
    // Lock & re-unlock (invalidating old sessionEpoch & writeToken) and seed a live message in roomGroupId20
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await tauri.groupUpsert({
      id: roomGroupId20,
      name: "New Profile Same URL Group",
      creator: myFpr,
      members: [myFpr],
      createdAt: Date.now(),
    });
    const survivingGrpMsgEnc = await pqSession.encryptLocalStringWithSession(null, "must-not-delete-me", "msg");
    await tauri.messageAdd({
      contactId: null,
      groupId: roomGroupId20,
      direction: "out",
      body: survivingGrpMsgEnc,
      msgId: "r20_surviving_grp_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "room",
      createdAt: Date.now(),
    });
    const grpDelSpy20 = vi.spyOn(tauri, "groupDelete");
    releaseApprovalList();
    const approvalRes = await act(async () => approvalPromise);
    pauseApprovalListSpy.mockRestore();
    expect(approvalRes).toBe("pending");
    expect(grpDelSpy20).not.toHaveBeenCalled();
    grpDelSpy20.mockRestore();
    expect(mock.db.groups.some((g) => g.id === roomGroupId20)).toBe(true);
    expect(mock.db.messages.some((m) => m.msgId === "r20_surviving_grp_msg")).toBe(true);

    //   Part 2: importOfflineEncryptedFile incomplete rollback (0/2 chunks) bumps refreshStateVersionRef,
    //           removes rolled-back message from DB and store.messages, and discards stale in-flight refresh()!
    const peer20 = await pgp.generateIdentity({ name: "PeerR20", email: "peer20@example.org", passphrase: pass });
    const peer20Fpr = normalizeFpr(peer20.fingerprint);
    keyLookupMap.set(peer20Fpr, peer20.publicKey);
    let con20!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con20 = await store.addContactFromKey(peer20.publicKey, "PeerR20");
    });
    const impFid = "20202020202020202020202020200001";
    const impFileKey = generateFileKey();
    const impFullPlain = new Uint8Array(2048).fill(0x41);
    const impSha = sha256BytesHex(impFullPlain);
    const impManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: impFid,
      name: "incomplete-r20.bin",
      mime: "application/octet-stream",
      size: impFullPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: impSha,
      fileKeyB64: b64(impFileKey),
    };
    const impManifestCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(impManifest),
      store.identity!.publicKey,
      peer20.privateKey,
      pass,
    );
    const impManifestBlocks = splitMessage(impManifestCipher, { msgId: randomMsgId() }).map((b) => b.text);
    const impChunk0 = encryptFileChunk({
      fileKey: impFileKey,
      fileId: impFid,
      idx: 0,
      totalChunks: 2,
      fileSha256: impSha,
      plaintext: impFullPlain.slice(0, 1024),
    });
    // Header + only 1 of 2 chunks -> hits post-loop incomplete rollback branch!
    const incompletePf1 =
      formatOfflineStreamHeader(impManifestBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: impChunk0.nonceB64, ctB64: impChunk0.ctB64 });
    let staleRefreshPromise: Promise<void> | null = null;
    let releaseStaleRefresh!: () => void;
    let staleRefreshPaused = false;
    let rolledBackImpMsgId: number | null = null;
    const origPartList20 = tauri.partialList;
    const origMsgDel20 = tauri.messageDelete;
    const pauseMsgDel20Spy = vi.spyOn(tauri, "messageDelete").mockImplementationOnce(async (id, ep, tok) => {
      rolledBackImpMsgId = id;
      let signalPaused!: () => void;
      const pausedReady = new Promise<void>((resolve) => {
        signalPaused = resolve;
      });
      const pauseRefreshSpy = vi.spyOn(tauri, "partialList").mockImplementationOnce(async () => {
        staleRefreshPaused = true;
        signalPaused();
        await new Promise<void>((resolve) => {
          releaseStaleRefresh = resolve;
        });
        return origPartList20();
      });
      staleRefreshPromise = store.refresh();
      await pausedReady;
      pauseRefreshSpy.mockRestore();
      return origMsgDel20(id, ep, tok);
    });
    let impErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(incompletePf1, con20.id);
      } catch (e) {
        impErr = e;
      }
    });
    expect(String(impErr)).toMatch(/仅收到 1 \/ 2 片/);
    expect(pauseMsgDel20Spy).toHaveBeenCalledTimes(1);
    expect(rolledBackImpMsgId).not.toBeNull();
    pauseMsgDel20Spy.mockRestore();
    expect(staleRefreshPaused).toBe(true);
    releaseStaleRefresh();
    await act(async () => {
      await staleRefreshPromise;
    });
    // Round-21 Minor: 校验真实数据库消息 ID 已删除（而非在加密密文 body 中搜索明文）
    expect(mock.db.messages.some((m) => m.id === rolledBackImpMsgId)).toBe(false);
    expect(mock.db.messages.filter((m) => m.contactId === con20.id)).toHaveLength(0);
    expect((store.messages[String(con20.id)] ?? []).some((m) => m.id === rolledBackImpMsgId)).toBe(false);

    // 9n-ii (Important C2): retryMessage MUST persist recycle WAL BEFORE messageDelete!
    //   1) If settingsSet("pendingAttachmentDeletionsEnc") fails -> messageDelete MUST NOT be called, old msg & slot preserved!
    //   2) If WAL + messageDelete succeed and session locks immediately -> unlock promotes wal:m:<id>:t<ts>:<sid> and cleans old slot!
    const { ws: ws20, bundle: bundle20 } = await connectRelaySession("wss://relay-r20.example", "tok_r20", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const sendRetryRes20 = await act(async () =>
      store.sendFile(
        { contact: con20 },
        { name: "retry-wal-r20.bin", type: "application/octet-stream", data: new Uint8Array(256).fill(0x33) },
      ),
    );
    const oldSid20 = sendRetryRes20.storageId!;
    const oldMsg20 = (store.messages[String(con20.id)] ?? []).find((m) => m.body.includes(oldSid20))!;
    mock.db.messages.find((m) => m.id === oldMsg20.id)!.status = "failed";
    await act(async () => {
      await store.refresh();
    });
    const failedMsg20 = (store.messages[String(con20.id)] ?? []).find((m) => m.id === oldMsg20.id)!;

    const origSetSet20 = tauri.settingsSet;
    const failWalSetSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeletionsEnc") throw new Error("disk full on WAL");
      return origSetSet20(k, v, ep, tok);
    });
    const msgDelSpy20 = vi.spyOn(tauri, "messageDelete");
    const msgCondDelSpy20 = vi.spyOn(tauri, "messageDeleteConditional");
    await act(async () => {
      await store.retryMessage(failedMsg20);
    });
    failWalSetSpy.mockRestore();
    expect(msgDelSpy20).not.toHaveBeenCalledWith(failedMsg20.id, expect.anything(), expect.anything());
    expect(msgCondDelSpy20).not.toHaveBeenCalled();
    msgDelSpy20.mockRestore();
    msgCondDelSpy20.mockRestore();
    expect(mock.db.messages.some((m) => m.id === failedMsg20.id)).toBe(true);
    expect((await tauri.attachmentInfo(oldSid20)).exists).toBe(true);

    // Part 2 of 9n-ii: WAL persists, messageDeleteConditional runs, then lock immediately before post-delete cleanup -> unlock cleans oldSid20!
    const origMsgDel20b = tauri.messageDeleteConditional;
    let lockedAfterMsgDel = false;
    const lockAfterMsgDelSpy = vi.spyOn(tauri, "messageDeleteConditional").mockImplementationOnce(async (p) => {
      const r = await origMsgDel20b(p);
      if (p.id === failedMsg20.id) {
        lockedAfterMsgDel = true;
        act(() => store.lock());
      }
      return r;
    });
    await act(async () => {
      await store.retryMessage(failedMsg20);
    });
    lockAfterMsgDelSpy.mockRestore();
    expect(lockedAfterMsgDel).toBe(true);
    await waitFor(() => expect(store.unlocked).toBe(false));
    expect(mock.db.messages.some((m) => m.id === failedMsg20.id)).toBe(false);
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await waitFor(async () => expect((await tauri.attachmentInfo(oldSid20)).exists).toBe(false), { timeout: 5000 });

    // 9n-iii (Important I4):
    //   1) Stale preCommit.rollback() from invalidated session MUST NOT decrement new session's deletingConversationOwnersRef!
    //   2) During preCommit.commit() (while WAL flush pauses BEFORE cleanupAttachmentsFromMessages),
    //      deletedConvEventsRef is ALREADY synchronously registered so an in-flight OOO is blocked & rolled back!
    const peer20b = await pgp.generateIdentity({ name: "PeerR20B", email: "peer20b@example.org", passphrase: pass });
    const peer20bFpr = normalizeFpr(peer20b.fingerprint);
    keyLookupMap.set(peer20bFpr, peer20b.publicKey);
    let con20b!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con20b = await store.addContactFromKey(peer20b.publicKey, "PeerR20B");
    });
    let releaseOldDel!: () => void;
    let oldDelPaused = false;
    const pauseOldDelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      oldDelPaused = true;
      await new Promise<void>((resolve) => {
        releaseOldDel = resolve;
      });
      throw new Error("old session delete failed");
    });
    const oldDelPromise = store.deleteContact(con20b.id).catch(() => {});
    await waitFor(() => expect(oldDelPaused).toBe(true));
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    let releaseNewDel!: () => void;
    let newDelPaused = false;
    const pauseNewDelSpy = vi.spyOn(tauri, "contactDeleteGuarded").mockImplementationOnce(async () => {
      newDelPaused = true;
      await new Promise<void>((resolve) => {
        releaseNewDel = resolve;
      });
      throw new Error("new session rollback");
    });
    const newDelPromise = store.deleteContact(con20b.id).catch(() => {});
    await waitFor(() => expect(newDelPaused).toBe(true));
    releaseOldDel();
    await oldDelPromise;
    pauseOldDelSpy.mockRestore();
    const oooGuardFid = "20202020202020202020202020200002";
    const oooGuardChunk = {
      v: 1 as const,
      kind: "pigeon-file-chunk" as const,
      fileId: oooGuardFid,
      idx: 0,
      totalChunks: 2,
      nonceB64: b64(new Uint8Array(24).fill(9)),
      ctB64: b64(new Uint8Array(32).fill(4)),
    };
    const oooGuardCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(oooGuardChunk),
      store.identity!.publicKey,
      peer20b.privateKey,
      pass,
    );
    const oooGuardBlocks = splitMessage(oooGuardCipher, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n");
    const blockedWhileNewDel = await act(async () => store.receivePaste(oooGuardBlocks, con20b.id));
    expect(blockedWhileNewDel.errors.length).toBeGreaterThan(0);
    expect(blockedWhileNewDel.addedCount).toBe(0);
    releaseNewDel();
    await newDelPromise;
    pauseNewDelSpy.mockRestore();

    // Part 2 of 9n-iii: Start OOO paused right after messageExists, then commit deleteContact while commit() pauses in WAL flush ->
    //                   releasing OOO MUST still see deletedConvEventsRef / deletingConversationOwnersRef and NEVER persist!
    const peer20c = await pgp.generateIdentity({ name: "PeerR20C", email: "peer20c@example.org", passphrase: pass });
    const peer20cFpr = normalizeFpr(peer20c.fingerprint);
    keyLookupMap.set(peer20cFpr, peer20c.publicKey);
    let con20c!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con20c = await store.addContactFromKey(peer20c.publicKey, "PeerR20C");
    });
    const oooGapFid = "20202020202020202020202020200003";
    const oooGapChunk = {
      v: 1 as const,
      kind: "pigeon-file-chunk" as const,
      fileId: oooGapFid,
      idx: 0,
      totalChunks: 2,
      nonceB64: b64(new Uint8Array(24).fill(3)),
      ctB64: b64(new Uint8Array(32).fill(5)),
    };
    const oooGapCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(oooGapChunk),
      store.identity!.publicKey,
      peer20c.privateKey,
      pass,
    );
    const oooGapBlocks = splitMessage(oooGapCipher, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n");
    // Give con20c a dummy attachment message so preCommit.commit() actually flushes pendingAttachmentDeletionsEnc
    const dummyAttEnc = await pqSession.encryptLocalStringWithSession(
      null,
      encodeAttachmentMessage({
        fileId: "20202020202020202020202020200099",
        storageId: "20202020202020202020202020200099",
        name: "d.bin",
        mime: "application/octet-stream",
        size: 16,
        sha256: "b".repeat(64),
        totalChunks: 1,
      }),
      "msg",
    );
    await tauri.messageAdd({
      contactId: con20c.id,
      groupId: null,
      direction: "out",
      body: dummyAttEnc,
      msgId: "r20_con20c_att_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    await act(async () => {
      await store.refresh();
    });
    const origMsgExists20 = tauri.messageExists;
    let releaseOooPreDec!: () => void;
    let oooPreDecPaused = false;
    const pauseOooMsgExistsSpy = vi.spyOn(tauri, "messageExists").mockImplementationOnce(async (mid, sf, gid) => {
      oooPreDecPaused = true;
      await new Promise<void>((resolve) => {
        releaseOooPreDec = resolve;
      });
      return origMsgExists20(mid, sf, gid);
    });
    const gapOooPromise = store.receivePaste(oooGapBlocks, con20c.id);
    await waitFor(() => expect(oooPreDecPaused).toBe(true));
    pauseOooMsgExistsSpy.mockRestore();
    let walWriteCount = 0;
    let releaseCommitFlush!: () => void;
    let commitFlushPaused = false;
    const origSetSet20c = tauri.settingsSet;
    const pauseCommitFlushSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "pendingAttachmentDeletionsEnc") {
        walWriteCount += 1;
        if (walWriteCount === 2) {
          commitFlushPaused = true;
          await new Promise<void>((resolve) => {
            releaseCommitFlush = resolve;
          });
        }
      }
      return origSetSet20c(k, v, ep, tok);
    });
    const con20cDelPromise = store.deleteContact(con20c.id);
    await waitFor(() => expect(commitFlushPaused).toBe(true));
    releaseOooPreDec();
    const gapOooRep = await act(async () => gapOooPromise);
    expect(gapOooRep.errors.length).toBeGreaterThan(0);
    // Round-21 Minor: 按真实持久化传输记录的 fileId 校验零残余（而非在哈希派生键名中搜素）
    expect([...mock.db.fileTransfers.values()].some((r) => r.fileId === oooGapFid)).toBe(false);
    releaseCommitFlush();
    await act(async () => {
      await con20cDelPromise;
    });
    pauseCommitFlushSpy.mockRestore();

    // 9n-iv (Important I6):
    //   1) Concurrent COMPLETED_CHUNK_KEYS_SETTING encryptions serialize cleanly (no out-of-order overwrite)
    //   2) Unlock sync-image finalization persists syncimg:<origin>:<fileId>:<sid>:<sha>:<total> so reconnect replay ACKs!
    const { ws: ws20b } = await connectRelaySession("wss://relay-r20.example", "tok_r20_b", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const mkSyncImg = async (sid: string, originDev: string, byteVal: number) => {
      const fk = generateFileKey();
      const plain = new Uint8Array(48).fill(byteVal);
      const sha = sha256BytesHex(plain);
      const encChunk = encryptFileChunk({ fileKey: fk, fileId: sid, idx: 0, totalChunks: 1, fileSha256: sha, plaintext: plain });
      await tauri.fileTransferUpsert({
        storageId: sid,
        fileId: sid,
        senderFpr: myFpr,
        direction: "out",
        contactId: con20b.id,
        groupId: null,
        status: "sync-receiving",
        verified: false,
        payload: await pqSession.encryptLocalStringWithSession(
          null,
          JSON.stringify({
            kind: "sync-image",
            originDeviceId: originDev,
            fileId: sid,
            localStorageId: sid,
            fileKeyB64: b64(fk),
            meta: { fileId: sid, name: `${sid}.png`, mime: "image/png", size: plain.byteLength, sha256: sha, totalChunks: 1 },
            receivedChunks: [],
            peerFpr: peer20bFpr,
          }),
          "file-transfer",
        ),
        updatedAt: Date.now(),
      });
      const payload: SyncPayload = {
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: originDev,
        fileId: sid,
        storageKey: sid,
        idx: 0,
        totalChunks: 1,
        fileSha256: sha,
        nonceB64: encChunk.nonceB64,
        ctB64: encChunk.ctB64,
      };
      const mid = randomMsgId();
      const seal = await pqSession.sealV2WithActive(
        encodeSyncPayload(payload),
        myFpr,
        [{ fpr: myFpr, bundle: bundle20 }],
        { bundle: bundle20, ctx: { roomId: selfSyncRoomId(myFpr), msgId: mid, recipients: [myFpr] } },
      );
      const blocks = splitMessageForNetwork(sealToBytes(seal), DEFAULT_RELAY_BLOCK_LIMITS, {
        preferredChunkSize: NET_FILE_BLOCK_SIZE,
        msgId: mid,
      }).map((b) => b.text);
      return { fk, plain, sha, payload, mid, blocks };
    };
    const imgA = await mkSyncImg("202020202020202020202020202000aa", "dev_r20_a", 0x11);
    const imgB = await mkSyncImg("202020202020202020202020202000bb", "dev_r20_b", 0x22);
    const origEncLocal20 = pqSession.encryptLocalStringWithSession;
    let releaseFirstCompletedEnc!: () => void;
    let firstCompletedEncPaused = false;
    const pauseCompletedEncSpy = vi
      .spyOn(pqSession, "encryptLocalStringWithSession")
      .mockImplementation(async (h, plain, scope) => {
        if (scope === "completed-chunks" && !firstCompletedEncPaused) {
          firstCompletedEncPaused = true;
          await new Promise<void>((resolve) => {
            releaseFirstCompletedEnc = resolve;
          });
        }
        return origEncLocal20(h, plain, scope);
      });
    const dispBothSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      ws20b.emit({ type: "sync_message", from_device_id: "dev_r20_a", msg_id: imgA.mid, blocks: imgA.blocks, queue_id: 9201 });
      ws20b.emit({ type: "sync_message", from_device_id: "dev_r20_b", msg_id: imgB.mid, blocks: imgB.blocks, queue_id: 9202 });
    });
    await waitFor(() => expect(firstCompletedEncPaused).toBe(true));
    await waitFor(() => expect(dispBothSpy).toHaveBeenCalledTimes(2));
    releaseFirstCompletedEnc();
    await act(async () => {
      await Promise.all(dispBothSpy.mock.results.map((r) => r.value));
    });
    dispBothSpy.mockRestore();
    pauseCompletedEncSpy.mockRestore();
    const rawCompleted20 = mock.db.settings.get("completed_chunk_keys_v1");
    expect(rawCompleted20).toBeTruthy();
    const decCompleted20 = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawCompleted20!, "completed-chunks", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(decCompleted20).toContain(`syncimg:dev_r20_a:202020202020202020202020202000aa:202020202020202020202020202000aa:${imgA.sha}:1`);
    expect(decCompleted20).toContain(`syncimg:dev_r20_b:202020202020202020202020202000bb:202020202020202020202020202000bb:${imgB.sha}:1`);

    // Unlock sync-image finalization persistence check: seed a ready-to-assemble sync-receiving image on disk, lock & unlock!
    const unlockSid = "202020202020202020202020202000cc";
    const unlockKey = generateFileKey();
    const unlockPlain = new Uint8Array(64).fill(0x77);
    const unlockSha = sha256BytesHex(unlockPlain);
    const encLocalChunk0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, unlockSid, 0, unlockPlain, 1);
    await tauri.attachmentPutChunk(unlockSid, 0, b64(encLocalChunk0));
    await tauri.fileTransferUpsert({
      storageId: unlockSid,
      fileId: unlockSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: con20b.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          kind: "sync-image",
          originDeviceId: "dev_r20_unlock",
          fileId: unlockSid,
          localStorageId: unlockSid,
          fileKeyB64: b64(unlockKey),
          meta: { fileId: unlockSid, name: "unlock-fin.png", mime: "image/png", size: unlockPlain.byteLength, sha256: unlockSha, totalChunks: 1 },
          receivedChunks: [0],
          peerFpr: peer20bFpr,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await waitFor(async () => expect((await tauri.attachmentInfo(unlockSid)).verified).toBe(true), { timeout: 5000 });
    await waitFor(() => expect(mock.db.fileTransfers.has(unlockSid)).toBe(false), { timeout: 5000 });
    const rawCompletedUnlock = mock.db.settings.get("completed_chunk_keys_v1");
    expect(rawCompletedUnlock).toBeTruthy();
    const decCompletedUnlock = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, rawCompletedUnlock!, "completed-chunks", { allowLegacyPlaintext: false }),
    ) as string[];
    expect(decCompletedUnlock).toContain(`syncimg:dev_r20_unlock:${unlockSid}:${unlockSid}:${unlockSha}:1`);

    // Reconnect and replay the final chunk for unlockSid -> MUST immediately ACK via RelayClient.ack([9205])!
    const { ws: ws20c } = await connectRelaySession("wss://relay-r20.example", "tok_r20_c", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const unlockEncChunk = encryptFileChunk({
      fileKey: unlockKey,
      fileId: unlockSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: unlockSha,
      plaintext: unlockPlain,
    });
    const unlockReplayPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r20_unlock",
      fileId: unlockSid,
      storageKey: unlockSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: unlockSha,
      nonceB64: unlockEncChunk.nonceB64,
      ctB64: unlockEncChunk.ctB64,
    };
    const unlockReplayMid = randomMsgId();
    const unlockReplaySeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(unlockReplayPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle20 }],
      { bundle: bundle20, ctx: { roomId: selfSyncRoomId(myFpr), msgId: unlockReplayMid, recipients: [myFpr] } },
    );
    const unlockReplayBlocks = splitMessageForNetwork(sealToBytes(unlockReplaySeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: unlockReplayMid,
    }).map((b) => b.text);
    const ackUnlockSpy = vi.spyOn(RelayClient.prototype, "ack");
    const dispUnlockSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      ws20c.emit({
        type: "sync_message",
        from_device_id: "dev_r20_unlock",
        msg_id: unlockReplayMid,
        blocks: unlockReplayBlocks,
        queue_id: 9205,
      });
    });
    await waitFor(() => expect(dispUnlockSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispUnlockSpy.mock.results[0].value;
    });
    dispUnlockSpy.mockRestore();
    expect(ackUnlockSpy.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9205))).toBe(true);
    ackUnlockSpy.mockRestore();
    void ws20;
  }, 60000);

  it("Round-21 regressions (Critical 1..3 + Important 1..4): DB-verified group rollback preserves existing messages, slot-locked import rollback preserves verified copy, retryMessage cross-session guard + shared-slot concurrent WAL, manifest delete-window orphan guard, completion-evidence checkpoint retention & volatile-buffer no-ACK", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    const roomUrl21 = "https://room-r21-existing.example";
    const roomGroupId21 = stableGroupIdForRoomUrl(roomUrl21);
    const mockRoomFetch21: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/join-status")) {
        return new Response(
          JSON.stringify({ ok: true, status: "approved", fingerprint: "self", room_name: "R21 Existing Room" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockRoomFetch21}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round21-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR21", email: "owner21@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const keyLookupMap = new Map<string, string>();
    const connectRelaySession = async (
      wsUrl: string,
      token: string,
      opts?: { device_sync_enabled?: boolean; device_count?: number },
    ) => {
      act(() => store.connectRelay(wsUrl));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data) as Record<string, unknown>;
        if (frame.type === "key_lookup") {
          const fpr = String(frame.fingerprint ?? "").toLowerCase();
          ws.emit({ type: "key", fingerprint: frame.fingerprint, public_key: keyLookupMap.get(fpr) ?? "", bundle: null });
        } else if (frame.type === "send") {
          ws.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: false });
        } else if (frame.type === "sync_send" && typeof frame.msg_id === "string") {
          ws.emit({ type: "sync_ack", msg_id: frame.msg_id, delivered: 1, queued: 0 });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR21",
          nonce: `nr21_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") {
          bundle = JSON.parse(authFrame.bundle) as BundleV2;
        }
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          ...(opts?.device_sync_enabled ? { device_sync_enabled: true, device_count: opts.device_count ?? 2 } : {}),
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    // 9o-i (Critical 1): Existing DB group missing from stale in-memory groupsRef MUST NOT be cascade-deleted on rollback!
    const epPending21 = {
      id: "ep_r21_pending",
      url: roomUrl21,
      secret: "sec21",
      mode: "group" as const,
      name: "R21 Room",
      transport: "http" as const,
      contactId: null,
      groupId: null,
      expectedPeerFpr: null,
      approvalStatus: "pending" as const,
      approvalReason: null,
      pendingToken: "ptok_r21",
      pendingNote: null,
      revision: 1,
      wasApproved: false,
      createdAt: Date.now(),
    };
    mock.db.settings.set(
      "roomEndpoints",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([epPending21]), "endpoints"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.roomEndpoints.some((e) => e.id === epPending21.id)).toBe(true));
    // Insert existing group & message directly into DB while in-memory store.groups does NOT yet contain roomGroupId21!
    mock.db.groups.push({
      id: roomGroupId21,
      name: "PreExistingDBGroup",
      creator: myFpr,
      members: [myFpr, "bb".repeat(20)],
      membershipUnverified: false,
      createdAt: Date.now() - 10_000,
    });
    const keepGrpMsgEnc = await pqSession.encryptLocalStringWithSession(null, "keep-existing-group-history", "msg");
    mock.db.messages.push({
      id: Math.max(100_000, ...mock.db.messages.map((m) => m.id)) + 1,
      contactId: null,
      groupId: roomGroupId21,
      direction: "out",
      body: keepGrpMsgEnc,
      msgId: "r21_existing_grp_msg",
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "room",
      createdAt: Date.now() - 5_000,
    });
    expect(store.groups.some((g) => g.id === roomGroupId21)).toBe(false);
    // Force messagesListByGroup to throw inside checkRoomApprovalStatus so rollbackGroup runs!
    const failGrpMsgsSpy = vi.spyOn(tauri, "messagesListByGroup").mockRejectedValueOnce(new Error("transient read err"));
    const grpDelSpy21 = vi.spyOn(tauri, "groupDelete");
    let approvalErr21: unknown = null;
    await act(async () => {
      try {
        await store.checkRoomApprovalStatus(epPending21.id);
      } catch (e) {
        approvalErr21 = e;
      }
    });
    expect(String(approvalErr21)).toMatch(/transient read err/);
    failGrpMsgsSpy.mockRestore();
    expect(grpDelSpy21).not.toHaveBeenCalled();
    grpDelSpy21.mockRestore();
    expect(mock.db.groups.find((g) => g.id === roomGroupId21)?.name).toBe("PreExistingDBGroup");
    expect(mock.db.groups.find((g) => g.id === roomGroupId21)?.members).toContain("bb".repeat(20));
    expect(mock.db.messages.some((m) => m.msgId === "r21_existing_grp_msg")).toBe(true);

    // 9o-ii (Critical 2): Old incomplete offline import rollback under withFileSlotLock MUST NOT delete a concurrently verified attachment!
    const peer21 = await pgp.generateIdentity({ name: "PeerR21", email: "peer21@example.org", passphrase: pass });
    const peer21Fpr = normalizeFpr(peer21.fingerprint);
    keyLookupMap.set(peer21Fpr, peer21.publicKey);
    let con21!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con21 = await store.addContactFromKey(peer21.publicKey, "PeerR21");
    });
    const imp21Fid = "21212121212121212121212121210001";
    const imp21Key = generateFileKey();
    const imp21Plain = new Uint8Array(2048).fill(0x61);
    const imp21Sha = sha256BytesHex(imp21Plain);
    const imp21Manifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: imp21Fid,
      name: "race-complete-r21.bin",
      mime: "application/octet-stream",
      size: imp21Plain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: imp21Sha,
      fileKeyB64: b64(imp21Key),
    };
    const imp21Cipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(imp21Manifest),
      store.identity!.publicKey,
      peer21.privateKey,
      pass,
    );
    const imp21Blocks = splitMessage(imp21Cipher, { msgId: randomMsgId() }).map((b) => b.text);
    const imp21Chunk0 = encryptFileChunk({
      fileKey: imp21Key,
      fileId: imp21Fid,
      idx: 0,
      totalChunks: 2,
      fileSha256: imp21Sha,
      plaintext: imp21Plain.slice(0, 1024),
    });
    const incomplete21Pf1 =
      formatOfflineStreamHeader(imp21Blocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: imp21Chunk0.nonceB64, ctB64: imp21Chunk0.ctB64 });
    const imp21Sid = deriveLocalStorageId(peer21Fpr, imp21Fid, {
      conversationKey: `c:${con21.id}`,
      manifestSha256: imp21Sha,
    });
    // Round-22 Minor 2: Ensure 9o-ii ACTUALLY enters locked rollbackIncompleteImport (first post-loop attachmentInfo returns unverified,
    // then concurrent transfer verifies imp21Sid right inside rollbackIncompleteImport's withFileSlotLock check)!
    const origAttInfo21 = tauri.attachmentInfo;
    let simulatedConcurrentVerify = false;
    let postLoopInfoCalls = 0;
    const simCompleteSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      if (sid === imp21Sid && mock.db.attChunks.has(`${imp21Sid}:0`)) {
        postLoopInfoCalls += 1;
        if (postLoopInfoCalls === 1) {
          // Return unverified on outer post-loop check so importOfflineEncryptedFile enters rollbackIncompleteImport!
          return { exists: false, size: 0, verified: false, legacy: false };
        }
        if (!simulatedConcurrentVerify) {
          simulatedConcurrentVerify = true;
          const encC1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, imp21Sid, 1, imp21Plain.slice(1024), 2);
          await tauri.attachmentPutChunk(imp21Sid, 1, b64(encC1));
          await tauri.attachmentAssemble(imp21Sid, 2);
          await tauri.attachmentMarkVerified(imp21Sid, {
            format: "pga2",
            plainSize: imp21Plain.byteLength,
            sha256: imp21Sha,
            totalChunks: 2,
          });
        }
      }
      return origAttInfo21(sid);
    });
    const attDelImpSpy = vi.spyOn(tauri, "attachmentDelete");
    const ftDelImpSpy = vi.spyOn(tauri, "fileTransferDelete");
    const msgDelImpSpy = vi.spyOn(tauri, "messageDelete");
    await act(async () => {
      await store.importOfflineEncryptedFile(incomplete21Pf1, con21.id);
    });
    simCompleteSpy.mockRestore();
    expect(postLoopInfoCalls).toBeGreaterThanOrEqual(2);
    expect(simulatedConcurrentVerify).toBe(true);
    expect(attDelImpSpy).not.toHaveBeenCalledWith(imp21Sid, expect.anything(), expect.anything());
    expect(ftDelImpSpy).not.toHaveBeenCalledWith(imp21Sid, expect.anything(), expect.anything());
    expect(msgDelImpSpy).not.toHaveBeenCalled();
    attDelImpSpy.mockRestore();
    ftDelImpSpy.mockRestore();
    msgDelImpSpy.mockRestore();
    expect((await tauri.attachmentInfo(imp21Sid)).verified).toBe(true);

    // 9o-iii (Critical 3 + Important 1):
    //   Part 1: retryMessage paused in attachmentInfo across lock/re-unlock MUST reject with 0 manifest send frames!
    const { ws: ws21, bundle: bundle21 } = await connectRelaySession("wss://relay-r21.example", "tok_r21", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const sendR21 = await act(async () =>
      store.sendFile(
        { contact: con21 },
        { name: "r21-retry-guard.bin", type: "application/octet-stream", data: new Uint8Array(256).fill(0x5a) },
      ),
    );
    const sidR21 = sendR21.storageId!;
    const msgR21 = (store.messages[String(con21.id)] ?? []).find((m) => m.body.includes(sidR21))!;
    mock.db.messages.find((m) => m.id === msgR21.id)!.status = "failed";
    await act(async () => {
      await store.refresh();
    });
    const failedR21 = (store.messages[String(con21.id)] ?? []).find((m) => m.id === msgR21.id)!;

    let releaseRetryInfo!: () => void;
    let retryInfoPaused = false;
    const pauseRetryInfoSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementationOnce(async (sid) => {
      if (sid === sidR21) {
        retryInfoPaused = true;
        await new Promise<void>((resolve) => {
          releaseRetryInfo = resolve;
        });
      }
      return origAttInfo21(sid);
    });
    const staleRetryPromise = store.retryMessage(failedR21);
    await waitFor(() => expect(retryInfoPaused).toBe(true));
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const { ws: ws21After } = await connectRelaySession("wss://relay-r21.example", "tok_r21_after", {
      device_sync_enabled: true,
      device_count: 2,
    });
    ws21After.sent.length = 0;
    releaseRetryInfo();
    await expect(staleRetryPromise).rejects.toThrow(/会话已锁定|已切换|取消/);
    pauseRetryInfoSpy.mockRestore();
    expect(ws21After.sent.filter((f) => f.type === "send")).toHaveLength(0);

    //   Part 2 (Important 1): Shared slot last TWO failed messages retried concurrently -> BOTH write per-message WAL before delete;
    //                        locking right after second messageDelete still cleans shared slot on unlock!
    const sharedCopyEnc = await pqSession.encryptLocalStringWithSession(null, failedR21.body, "msg");
    const sharedCopyRow = await tauri.messageAdd({
      contactId: con21.id,
      groupId: null,
      direction: "out",
      body: sharedCopyEnc,
      msgId: "r21_shared_second_ref",
      blocks: [],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: Date.now() + 1,
    });
    await act(async () => {
      await store.refresh();
    });
    const refMsg1 = (store.messages[String(con21.id)] ?? []).find((m) => m.id === failedR21.id)!;
    const refMsg2 = (store.messages[String(con21.id)] ?? []).find((m) => m.id === sharedCopyRow.id)!;
    const origMsgDel21 = tauri.messageDeleteConditional;
    let deletedBothCount = 0;
    const lockOnSecondDelSpy = vi.spyOn(tauri, "messageDeleteConditional").mockImplementation(async (p) => {
      const r = await origMsgDel21(p);
      if (p.id === refMsg1.id || p.id === refMsg2.id) {
        deletedBothCount += 1;
        if (deletedBothCount === 2) {
          act(() => store.lock());
        }
      }
      return r;
    });
    await act(async () => {
      await Promise.all([store.retryMessage(refMsg1), store.retryMessage(refMsg2)]);
    });
    lockOnSecondDelSpy.mockRestore();
    expect(deletedBothCount).toBe(2);
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await waitFor(async () => expect((await tauri.attachmentInfo(sidR21)).exists).toBe(false), { timeout: 5000 });

    // 9o-iv (Important 2): Deleting contact while incoming file manifest pauses in encryptMessageBody MUST NOT leave orphan message!
    const peer21Orph = await pgp.generateIdentity({ name: "PeerOrph21", email: "orph21@example.org", passphrase: pass });
    const peer21OrphFpr = normalizeFpr(peer21Orph.fingerprint);
    let conOrph21!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conOrph21 = await store.addContactFromKey(peer21Orph.publicKey, "PeerOrph21");
    });
    const orphFid = "21212121212121212121212121210002";
    const orphManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: orphFid,
      name: "orphan-r21.bin",
      mime: "application/octet-stream",
      size: 1024,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: "c".repeat(64),
      fileKeyB64: b64(generateFileKey()),
    };
    const orphCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(orphManifest),
      store.identity!.publicKey,
      peer21Orph.privateKey,
      pass,
    );
    const orphBlocks = splitMessage(orphCipher, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n");
    const origEncLocal21 = pqSession.encryptLocalStringWithSession;
    let releaseOrphEnc!: () => void;
    let orphEncPaused = false;
    const pauseOrphEncSpy = vi.spyOn(pqSession, "encryptLocalStringWithSession").mockImplementation(async (h, plain, scope) => {
      if (scope === "msg" && plain.includes(orphFid) && !orphEncPaused) {
        orphEncPaused = true;
        await new Promise<void>((resolve) => {
          releaseOrphEnc = resolve;
        });
      }
      return origEncLocal21(h, plain, scope);
    });
    const orphPastePromise = store.receivePaste(orphBlocks, conOrph21.id);
    await waitFor(() => expect(orphEncPaused).toBe(true));
    pauseOrphEncSpy.mockRestore();
    await act(async () => {
      await store.deleteContact(conOrph21.id);
    });
    releaseOrphEnc();
    const orphRep = await act(async () => orphPastePromise);
    expect(orphRep.errors.length).toBeGreaterThan(0);
    expect(mock.db.messages.some((m) => m.contactId === conOrph21.id)).toBe(false);

    // 9o-v (Important 3 & 4):
    //   1) Failed completed_chunk_keys_v1 write keeps sync-receiving checkpoint and skips ACK; subsequent retry succeeds and ACKs!
    //   2) Duplicate pre-manifest sync-img chunk in volatile RAM MUST NOT ACK!
    const { ws: ws21Sync } = await connectRelaySession("wss://relay-r21.example", "tok_r21_sync", {
      device_sync_enabled: true,
      device_count: 2,
    });
    const evFailSid = "21212121212121212121212121210003";
    const evFailKey = generateFileKey();
    const evFailPlain = new Uint8Array(64).fill(0x88);
    const evFailSha = sha256BytesHex(evFailPlain);
    const evFailChunk = encryptFileChunk({
      fileKey: evFailKey,
      fileId: evFailSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: evFailSha,
      plaintext: evFailPlain,
    });
    await tauri.fileTransferUpsert({
      storageId: evFailSid,
      fileId: evFailSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: con21.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          kind: "sync-image",
          originDeviceId: "dev_r21_evfail",
          fileId: evFailSid,
          localStorageId: evFailSid,
          fileKeyB64: b64(evFailKey),
          meta: { fileId: evFailSid, name: "evfail.png", mime: "image/png", size: evFailPlain.byteLength, sha256: evFailSha, totalChunks: 1 },
          receivedChunks: [],
          peerFpr: peer21Fpr,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const evFailPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r21_evfail",
      fileId: evFailSid,
      storageKey: evFailSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: evFailSha,
      nonceB64: evFailChunk.nonceB64,
      ctB64: evFailChunk.ctB64,
    };
    const evFailMid = randomMsgId();
    const evFailSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(evFailPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle21 }],
      { bundle: bundle21, ctx: { roomId: selfSyncRoomId(myFpr), msgId: evFailMid, recipients: [myFpr] } },
    );
    const evFailBlocks = splitMessageForNetwork(sealToBytes(evFailSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: evFailMid,
    }).map((b) => b.text);
    const origSetSet21 = tauri.settingsSet;
    const failCompletedSetSpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "completed_chunk_keys_v1") throw new Error("io error persisting completed_chunk_keys_v1");
      return origSetSet21(k, v, ep, tok);
    });
    const ackEvFailSpy = vi.spyOn(RelayClient.prototype, "ack");
    const dispEvFailSpy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      ws21Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r21_evfail",
        msg_id: evFailMid,
        blocks: evFailBlocks,
        queue_id: 9211,
      });
    });
    await waitFor(() => expect(dispEvFailSpy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await dispEvFailSpy.mock.results[0].value;
    });
    failCompletedSetSpy.mockRestore();
    // Evidence persist failed -> checkpoint MUST be preserved AND 9211 MUST NOT be ACKed!
    expect(mock.db.fileTransfers.has(evFailSid)).toBe(true);
    expect(ackEvFailSpy.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9211))).toBe(false);

    // Retry delivery once settingsSet recovers -> persists evidence, deletes checkpoint, leaves zero orphan chunk residue, AND ACKs 9212!
    // Also inject native Rust epoch error wording on first completed_chunk_keys_v1 write with real same-session epoch bump to verify Round-21 Important 4!
    let injectedNativeEpochErr = false;
    const nativeEpochRetrySpy = vi.spyOn(tauri, "settingsSet").mockImplementation(async (k, v, ep, tok) => {
      if (k === "completed_chunk_keys_v1" && !injectedNativeEpochErr) {
        injectedNativeEpochErr = true;
        // Advance workspaceEpochRef within the same unlocked session via clearWipePassphrase so withSameSessionEpochRetry sees a newer epoch
        await store.clearWipePassphrase(pass);
        throw new Error("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止");
      }
      return origSetSet21(k, v, ep, tok);
    });
    act(() => {
      ws21Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r21_evfail",
        msg_id: evFailMid,
        blocks: evFailBlocks,
        queue_id: 9212,
      });
    });
    await waitFor(() => expect(dispEvFailSpy).toHaveBeenCalledTimes(2));
    await act(async () => {
      await dispEvFailSpy.mock.results[1].value;
    });
    nativeEpochRetrySpy.mockRestore();
    expect(injectedNativeEpochErr).toBe(true);
    expect(mock.db.fileTransfers.has(evFailSid)).toBe(false);
    expect(mock.db.attChunks.has(`${evFailSid}:0`)).toBe(false);
    expect(ackEvFailSpy.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9212))).toBe(true);

    // Duplicate pre-manifest sync-img chunk in volatile RAM MUST NOT ACK either occurrence!
    const preManSid = "21212121212121212121212121210004";
    const preManPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r21_preman",
      fileId: preManSid,
      storageKey: preManSid,
      idx: 0,
      totalChunks: 2,
      fileSha256: "d".repeat(64),
      nonceB64: b64(new Uint8Array(24).fill(2)),
      ctB64: b64(new Uint8Array(32).fill(3)),
    };
    const preManMid = randomMsgId();
    const preManSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(preManPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle21 }],
      { bundle: bundle21, ctx: { roomId: selfSyncRoomId(myFpr), msgId: preManMid, recipients: [myFpr] } },
    );
    const preManBlocks = splitMessageForNetwork(sealToBytes(preManSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: preManMid,
    }).map((b) => b.text);
    act(() => {
      ws21Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r21_preman",
        msg_id: preManMid,
        blocks: preManBlocks,
        queue_id: 9213,
      });
    });
    await waitFor(() => expect(dispEvFailSpy).toHaveBeenCalledTimes(3));
    await act(async () => {
      await dispEvFailSpy.mock.results[2].value;
    });
    act(() => {
      ws21Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r21_preman",
        msg_id: preManMid,
        blocks: preManBlocks,
        queue_id: 9214,
      });
    });
    await waitFor(() => expect(dispEvFailSpy).toHaveBeenCalledTimes(4));
    await act(async () => {
      await dispEvFailSpy.mock.results[3].value;
    });
    expect(ackEvFailSpy.mock.calls.some(([ids]) => Array.isArray(ids) && (ids.includes(9213) || ids.includes(9214)))).toBe(false);
    dispEvFailSpy.mockRestore();
    ackEvFailSpy.mockRestore();
    void ws21;
  }, 60000);

  it("Round-22 regressions (Critical 1..2 + Important 1..5): atomic conditional groupDelete preserves concurrent message, sync-img post-fileTransferUpsert lock guard, same-name edit preserves live members & messages, sync-img attachmentInfo error defer + unverified assembled multi-chunk recovery, and full-payload pre-manifest dedupe", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    const roomUrl22A = "https://room-r22-cond.example";
    const roomGroupId22A = stableGroupIdForRoomUrl(roomUrl22A);
    const roomUrl22B = "https://room-r22-edit.example";
    const roomGroupId22B = stableGroupIdForRoomUrl(roomUrl22B);
    const mockRoomFetch22: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "group", name: "R22 Live Room", join_approval: false, version: "1.0" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.endsWith("/api/join-status")) {
        return new Response(
          JSON.stringify({ ok: true, status: "approved", fingerprint: "self", room_name: "R22 Cond Room" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockRoomFetch22}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round22-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR22", email: "owner22@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const connectRelay22 = async (token: string) => {
      act(() => store.connectRelay("wss://relay-r22.example"));
      const ws = FakeRelaySocket.last!;
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const frame = JSON.parse(data) as Record<string, unknown>;
        if (frame.type === "sync_send" && typeof frame.msg_id === "string") {
          ws.emit({ type: "sync_ack", msg_id: frame.msg_id, delivered: 1, queued: 0 });
        }
      };
      let bundle!: BundleV2;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR22",
          nonce: `nr22_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") bundle = JSON.parse(authFrame.bundle) as BundleV2;
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          device_sync_enabled: true,
          device_count: 2,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    // 9p-i Part 1 (Critical 1): Newly created group receives a concurrent message right before rollback -> atomic conditional groupDelete MUST preserve BOTH group and message!
    const epCond22 = {
      id: "ep_r22_cond",
      url: roomUrl22A,
      secret: "sec22a",
      mode: "group" as const,
      name: "R22 Cond Room",
      transport: "http" as const,
      contactId: null,
      groupId: null,
      expectedPeerFpr: null,
      approvalStatus: "pending" as const,
      approvalReason: null,
      pendingToken: "ptok_r22a",
      pendingNote: null,
      revision: 1,
      wasApproved: false,
      createdAt: Date.now(),
    };
    const epEdit22 = {
      id: "ep_r22_edit",
      url: roomUrl22B,
      secret: "sec22b",
      mode: "group" as const,
      name: "R22 Live Room",
      transport: "http" as const,
      contactId: null,
      groupId: roomGroupId22B,
      expectedPeerFpr: null,
      approvalStatus: null,
      approvalReason: null,
      pendingToken: null,
      pendingNote: null,
      revision: 1,
      wasApproved: true,
      createdAt: Date.now(),
    };
    mock.db.groups.push({
      id: roomGroupId22B,
      name: "R22 Live Room",
      creator: myFpr,
      members: [myFpr],
      membershipUnverified: false,
      createdAt: epEdit22.createdAt,
    });
    mock.db.settings.set(
      "roomEndpoints",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([epCond22, epEdit22]), "endpoints"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.roomEndpoints.some((e) => e.id === epCond22.id)).toBe(true));

    const origMsgsByGrp22 = tauri.messagesListByGroup;
    const injectConcurrentGrpMsgSpy = vi.spyOn(tauri, "messagesListByGroup").mockImplementationOnce(async (gid) => {
      if (gid === roomGroupId22A) {
        // Concurrent message arrives inside newly created group right before rollback runs!
        const encConc = await pqSession.encryptLocalStringWithSession(null, "r22-concurrent-group-msg", "msg");
        mock.db.messages.push({
          id: Math.max(200_000, ...mock.db.messages.map((m) => m.id)) + 1,
          contactId: null,
          groupId: roomGroupId22A,
          direction: "in",
          body: encConc,
          msgId: "r22_conc_grp_msg",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: "dd".repeat(20),
          channel: "room",
          createdAt: Date.now(),
        });
        throw new Error("simulated approval rollback");
      }
      return origMsgsByGrp22(gid);
    });
    let r22CondErr: unknown = null;
    await act(async () => {
      try {
        await store.checkRoomApprovalStatus(epCond22.id);
      } catch (e) {
        r22CondErr = e;
      }
    });
    injectConcurrentGrpMsgSpy.mockRestore();
    expect(String(r22CondErr)).toMatch(/simulated approval rollback/);
    expect(mock.db.groups.some((g) => g.id === roomGroupId22A)).toBe(true);
    expect(mock.db.messages.some((m) => m.msgId === "r22_conc_grp_msg")).toBe(true);

    // 9p-i Part 2 (Important 1): Same-name updateRoomEndpoint MUST NOT overwrite concurrently added member or message!
    const peer22 = await pgp.generateIdentity({ name: "PeerR22", email: "peer22@example.org", passphrase: pass });
    const peer22Fpr = normalizeFpr(peer22.fingerprint);
    let con22!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con22 = await store.addContactFromKey(peer22.publicKey, "PeerR22");
    });
    const origSettingsBatch22 = tauri.settingsBatchSetGuarded;
    let injectedLiveEditState = false;
    const injectLiveDuringEditSpy = vi.spyOn(tauri, "settingsBatchSetGuarded").mockImplementation(async (entries, ep, adv) => {
      const r = await origSettingsBatch22(entries, ep, adv);
      if (!injectedLiveEditState && entries.some((e) => e.key === "roomEndpoints")) {
        injectedLiveEditState = true;
        // Simulate concurrent group member join & message arrival in live state while updateRoomEndpoint commits settings!
        const liveGrp = mock.db.groups.find((g) => g.id === roomGroupId22B)!;
        liveGrp.members = [myFpr, peer22Fpr];
        const concEditEnc = await pqSession.encryptLocalStringWithSession(null, "live-msg-during-edit", "msg");
        mock.db.messages.push({
          id: Math.max(210_000, ...mock.db.messages.map((m) => m.id)) + 1,
          contactId: null,
          groupId: roomGroupId22B,
          direction: "in",
          body: concEditEnc,
          msgId: "r22_live_edit_msg",
          blocks: [],
          signatureOk: true,
          status: "local",
          senderFpr: peer22Fpr,
          channel: "room",
          createdAt: Date.now(),
        });
        await store.refresh();
      }
      return r;
    });
    await act(async () => {
      await store.updateRoomEndpoint(epEdit22.id, {
        url: roomUrl22B,
        secret: "sec22b_new",
        name: "R22 Live Room",
      });
    });
    injectLiveDuringEditSpy.mockRestore();
    expect(injectedLiveEditState).toBe(true);
    expect(store.groups.find((g) => g.id === roomGroupId22B)?.members).toContain(peer22Fpr);
    expect((store.messages[roomGroupId22B] ?? []).some((m) => m.msgId === "r22_live_edit_msg")).toBe(true);

    // 9p-ii (Critical 2): pigeon-sync-out-attachment pausing in fileTransferUpsert across lock/unlock MUST NOT leak plaintext msg or fileKey into new session!
    const { ws: ws22, bundle: bundle22 } = await connectRelay22("tok_r22_1");
    const leakFid = "22222222222222222222222222220001";
    const leakMetaPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "dev_r22_leak",
      targetType: "dm",
      peerFpr: peer22Fpr,
      msgId: "r22_sync_leak_msg",
      attachment: {
        fileId: leakFid,
        name: "leak-guard.png",
        mime: "image/png",
        size: 64,
        sha256: "e".repeat(64),
        totalChunks: 1,
      },
      createdAt: Date.now(),
      hasInlineImageSync: true,
      fileKeyB64: b64(generateFileKey()),
    };
    const leakMid = randomMsgId();
    const leakSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(leakMetaPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle22 }],
      { bundle: bundle22, ctx: { roomId: selfSyncRoomId(myFpr), msgId: leakMid, recipients: [myFpr] } },
    );
    const leakBlocks = splitMessageForNetwork(sealToBytes(leakSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: leakMid,
    }).map((b) => b.text);
    const origFtUpsert22 = tauri.fileTransferUpsert;
    let releaseLeakUpsert!: () => void;
    let leakUpsertPaused = false;
    const pauseLeakUpsertSpy = vi.spyOn(tauri, "fileTransferUpsert").mockImplementation(async (rec, ep, tok) => {
      const r = await origFtUpsert22(rec, ep, tok);
      if (rec.fileId === leakFid && !leakUpsertPaused) {
        leakUpsertPaused = true;
        await new Promise<void>((resolve) => {
          releaseLeakUpsert = resolve;
        });
      }
      return r;
    });
    const disp22Spy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    act(() => {
      ws22.emit({
        type: "sync_message",
        from_device_id: "dev_r22_leak",
        msg_id: leakMid,
        blocks: leakBlocks,
        queue_id: 9220,
      });
    });
    await waitFor(() => expect(leakUpsertPaused).toBe(true));
    pauseLeakUpsertSpy.mockRestore();
    // Lock BEFORE fileTransferUpsert resolves, clear DB row to prove old in-flight handler does NOT inject plaintext into locked/next session
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    mock.db.messages = mock.db.messages.filter((m) => m.msgId !== "r22_sync_leak_msg");
    mock.db.fileTransfers.delete(
      deriveLocalStorageId(myFpr, leakFid, { conversationKey: `c:${con22.id}` }),
    );
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    releaseLeakUpsert();
    await act(async () => {
      await disp22Spy.mock.results[0].value;
    });
    expect((store.messages[String(con22.id)] ?? []).some((m) => m.msgId === "r22_sync_leak_msg")).toBe(false);

    // 9p-iii (Important 2): rollbackIncompleteImport MUST NOT delete fileTransfer or attachment when st.storageId is referenced by another live message!
    const sharedImpFid = "22222222222222222222222222220004";
    const sharedImpKey = generateFileKey();
    const sharedImpPlain = new Uint8Array(2048).fill(0x52);
    const sharedImpSha = sha256BytesHex(sharedImpPlain);
    const sharedImpSid = deriveLocalStorageId(peer22Fpr, sharedImpFid, {
      conversationKey: `c:${con22.id}`,
      manifestSha256: sharedImpSha,
    });
    const sharedImpManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: sharedImpFid,
      name: "shared-imp-r22.bin",
      mime: "application/octet-stream",
      size: sharedImpPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: sharedImpSha,
      fileKeyB64: b64(sharedImpKey),
    };
    const sharedImpCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(sharedImpManifest),
      store.identity!.publicKey,
      peer22.privateKey,
      pass,
    );
    const sharedImpBlocks = splitMessage(sharedImpCipher, { msgId: randomMsgId() }).map((b) => b.text);
    const sharedImpChunk0 = encryptFileChunk({
      fileKey: sharedImpKey,
      fileId: sharedImpFid,
      idx: 0,
      totalChunks: 2,
      fileSha256: sharedImpSha,
      plaintext: sharedImpPlain.slice(0, 1024),
    });
    const sharedImpPf1 =
      formatOfflineStreamHeader(sharedImpBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: sharedImpChunk0.nonceB64, ctB64: sharedImpChunk0.ctB64 });
    // Pre-insert another live message referencing the same sharedImpSid (e.g. from a different msgId)
    const otherRefBody = encodeAttachmentMessage({
      fileId: sharedImpFid,
      storageId: sharedImpSid,
      name: "shared-imp-r22.bin",
      mime: "application/octet-stream",
      size: sharedImpPlain.byteLength,
      sha256: sharedImpSha,
      totalChunks: 2,
    });
    const otherRefEnc = await pqSession.encryptLocalStringWithSession(null, otherRefBody, "msg");
    await tauri.messageAdd({
      contactId: con22.id,
      groupId: null,
      direction: "in",
      body: otherRefEnc,
      msgId: "r22_other_ref_shared_sid",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer22Fpr,
      channel: "offline",
      createdAt: Date.now() - 1000,
    });
    await act(async () => {
      await store.refresh();
    });
    const ftDelSharedSpy = vi.spyOn(tauri, "fileTransferDelete");
    const attDelSharedSpy = vi.spyOn(tauri, "attachmentDelete");
    const msgDelSharedSpy = vi.spyOn(tauri, "messageDelete");
    let sharedImpErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(sharedImpPf1, con22.id);
      } catch (e) {
        sharedImpErr = e;
      }
    });
    expect(String(sharedImpErr)).toMatch(/不完整/);
    expect(ftDelSharedSpy).not.toHaveBeenCalledWith(sharedImpSid, expect.anything(), expect.anything());
    expect(attDelSharedSpy).not.toHaveBeenCalledWith(sharedImpSid, expect.anything(), expect.anything());
    expect(msgDelSharedSpy).not.toHaveBeenCalled();
    ftDelSharedSpy.mockRestore();
    attDelSharedSpy.mockRestore();
    msgDelSharedSpy.mockRestore();

    // 9p-iv (Important 4):
    //   1) attachmentInfo error during finalizeSyncImageChunk MUST defer (0 attachmentPutChunk calls, 0 ACKs)!
    //   2) Multi-chunk already-assembled .unverified file (no .tmp chunks left) MUST recover directly via verify + markVerified WITHOUT calling attachmentPutChunk or attachmentAssemble!
    const { ws: ws22Sync, bundle: bundle22Raw } = await connectRelay22("tok_r22_2");
    const bundle22Sync = bundle22Raw ?? bundle22;
    const unvSid = "22222222222222222222222222220002";
    const unvKey = generateFileKey();
    const unvPlain = new Uint8Array(FILE_CHUNK_SIZE + 128).fill(0x73);
    const unvSha = sha256BytesHex(unvPlain);
    // Assemble 2 encrypted chunks on disk, leave .unverified (NOT verified), and clear attChunks (simulating native Rust post-assemble .tmp removal!)
    const encU0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, unvSid, 0, unvPlain.slice(0, FILE_CHUNK_SIZE), 2);
    const encU1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, unvSid, 1, unvPlain.slice(FILE_CHUNK_SIZE), 2);
    await tauri.attachmentPutChunk(unvSid, 0, b64(encU0));
    await tauri.attachmentPutChunk(unvSid, 1, b64(encU1));
    await tauri.attachmentAssemble(unvSid, 2);
    expect(mock.db.attChunks.has(`${unvSid}:0`)).toBe(false);
    expect(mock.db.attChunks.has(`${unvSid}:1`)).toBe(false);
    expect((await tauri.attachmentInfo(unvSid)).verified).toBe(false);
    await tauri.fileTransferUpsert({
      storageId: unvSid,
      fileId: unvSid,
      senderFpr: myFpr,
      direction: "out",
      contactId: con22.id,
      groupId: null,
      status: "sync-receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          kind: "sync-image",
          originDeviceId: "dev_r22_unv",
          fileId: unvSid,
          localStorageId: unvSid,
          fileKeyB64: b64(unvKey),
          meta: { fileId: unvSid, name: "unv2chunk.png", mime: "image/png", size: unvPlain.byteLength, sha256: unvSha, totalChunks: 2 },
          receivedChunks: [0, 1],
          peerFpr: peer22Fpr,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const unvNetC1 = encryptFileChunk({
      fileKey: unvKey,
      fileId: unvSid,
      idx: 1,
      totalChunks: 2,
      fileSha256: unvSha,
      plaintext: unvPlain.slice(FILE_CHUNK_SIZE),
    });
    const unvPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r22_unv",
      fileId: unvSid,
      storageKey: unvSid,
      idx: 1,
      totalChunks: 2,
      fileSha256: unvSha,
      nonceB64: unvNetC1.nonceB64,
      ctB64: unvNetC1.ctB64,
    };
    const unvMid = randomMsgId();
    const unvSeal = await pqSession.sealV2WithActive(
      encodeSyncPayload(unvPayload),
      myFpr,
      [{ fpr: myFpr, bundle: bundle22Sync }],
      { bundle: bundle22Sync, ctx: { roomId: selfSyncRoomId(myFpr), msgId: unvMid, recipients: [myFpr] } },
    );
    const unvBlocks = splitMessageForNetwork(sealToBytes(unvSeal), DEFAULT_RELAY_BLOCK_LIMITS, {
      preferredChunkSize: NET_FILE_BLOCK_SIZE,
      msgId: unvMid,
    }).map((b) => b.text);
    const ack22Spy = vi.spyOn(RelayClient.prototype, "ack");
    const putChunk22Spy = vi.spyOn(tauri, "attachmentPutChunk");
    const assemble22Spy = vi.spyOn(tauri, "attachmentAssemble");
    const infoErrSpy = vi.spyOn(tauri, "attachmentInfo").mockRejectedValueOnce(new Error("transient stat err"));
    const dispIdxBeforeErr = disp22Spy.mock.calls.length;
    act(() => {
      ws22Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r22_unv",
        msg_id: unvMid,
        blocks: unvBlocks,
        queue_id: 9223,
      });
    });
    await waitFor(() => expect(disp22Spy).toHaveBeenCalledTimes(dispIdxBeforeErr + 1));
    await act(async () => {
      await disp22Spy.mock.results[dispIdxBeforeErr].value;
    });
    infoErrSpy.mockRestore();
    expect(putChunk22Spy).not.toHaveBeenCalled();
    expect(ack22Spy.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9223))).toBe(false);

    // Retry once attachmentInfo succeeds -> directly verifies & marks verified WITHOUT attachmentPutChunk or attachmentAssemble!
    const dispIdxBeforeRec = disp22Spy.mock.calls.length;
    act(() => {
      ws22Sync.emit({
        type: "sync_message",
        from_device_id: "dev_r22_unv",
        msg_id: unvMid,
        blocks: unvBlocks,
        queue_id: 9224,
      });
    });
    await waitFor(() => expect(disp22Spy).toHaveBeenCalledTimes(dispIdxBeforeRec + 1));
    await act(async () => {
      await disp22Spy.mock.results[dispIdxBeforeRec].value;
    });
    expect(putChunk22Spy).not.toHaveBeenCalled();
    expect(assemble22Spy).not.toHaveBeenCalled();
    expect((await tauri.attachmentInfo(unvSid)).verified).toBe(true);
    expect(mock.db.fileTransfers.has(unvSid)).toBe(false);
    expect(ack22Spy.mock.calls.some(([ids]) => Array.isArray(ids) && ids.includes(9224))).toBe(true);
    putChunk22Spy.mockRestore();
    assemble22Spy.mockRestore();

    // 9p-v (Important 5): Corrupted pre-manifest chunk (9225) + valid pre-manifest chunk (9226) for SAME idx=0 MUST NOT merge;
    // after manifest arrives, corrupted 9225 fails & ACKs while valid 9226 decrypts, verifies on disk, and ACKs!
    const dupFid = "22222222222222222222222222220003";
    const dupKey = generateFileKey();
    const dupPlain = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
    const dupSha = sha256BytesHex(dupPlain);
    const dupLocalSid = deriveLocalStorageId(myFpr, dupFid, {
      conversationKey: `c:${con22.id}`,
    });
    const dupValidEnc = encryptFileChunk({
      fileKey: dupKey,
      fileId: dupFid,
      idx: 0,
      totalChunks: 1,
      fileSha256: dupSha,
      plaintext: dupPlain,
    });
    const dupCorruptPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r22_dup",
      fileId: dupFid,
      storageKey: dupLocalSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: dupSha,
      nonceB64: dupValidEnc.nonceB64,
      ctB64: b64(new Uint8Array(32).fill(0xee)),
    };
    const dupValidPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-img-chunk",
      originDeviceId: "dev_r22_dup",
      fileId: dupFid,
      storageKey: dupLocalSid,
      idx: 0,
      totalChunks: 1,
      fileSha256: dupSha,
      nonceB64: dupValidEnc.nonceB64,
      ctB64: dupValidEnc.ctB64,
    };
    const dupManPayload: SyncPayload = {
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "dev_r22_dup",
      targetType: "dm",
      peerFpr: peer22Fpr,
      msgId: "r22_dup_valid_man",
      attachment: {
        fileId: dupFid,
        name: "dup-valid.png",
        mime: "image/png",
        size: dupPlain.byteLength,
        sha256: dupSha,
        totalChunks: 1,
      },
      createdAt: Date.now(),
      hasInlineImageSync: true,
      fileKeyB64: b64(dupKey),
    };
    const sealSyncFor22 = async (p: SyncPayload) => {
      const mid = randomMsgId();
      const s = await pqSession.sealV2WithActive(encodeSyncPayload(p), myFpr, [{ fpr: myFpr, bundle: bundle22Sync }], {
        bundle: bundle22Sync,
        ctx: { roomId: selfSyncRoomId(myFpr), msgId: mid, recipients: [myFpr] },
      });
      return {
        mid,
        blocks: splitMessageForNetwork(sealToBytes(s), DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId: mid,
        }).map((b) => b.text),
      };
    };
    const fCorrupt = await sealSyncFor22(dupCorruptPayload);
    const fValid = await sealSyncFor22(dupValidPayload);
    const fMan = await sealSyncFor22(dupManPayload);
    ack22Spy.mockClear();
    const dispBeforeDup = disp22Spy.mock.calls.length;
    act(() => {
      ws22Sync.emit({ type: "sync_message", from_device_id: "dev_r22_dup", msg_id: fCorrupt.mid, blocks: fCorrupt.blocks, queue_id: 9225 });
      ws22Sync.emit({ type: "sync_message", from_device_id: "dev_r22_dup", msg_id: fValid.mid, blocks: fValid.blocks, queue_id: 9226 });
    });
    await waitFor(() => expect(disp22Spy).toHaveBeenCalledTimes(dispBeforeDup + 2));
    await act(async () => {
      await Promise.all([disp22Spy.mock.results[dispBeforeDup].value, disp22Spy.mock.results[dispBeforeDup + 1].value]);
    });
    // Neither pre-manifest chunk is ACKed before manifest arrives
    expect(ack22Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9225);
    expect(ack22Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9226);

    // Manifest arrives -> replays corrupt 9225 (fails decrypt, ACKs 9225 only) AND valid 9226 (decrypts, verifies, persists evidence, ACKs 9226)!
    act(() => {
      ws22Sync.emit({ type: "sync_message", from_device_id: "dev_r22_dup", msg_id: fMan.mid, blocks: fMan.blocks, queue_id: 9227 });
    });
    await waitFor(() => expect(disp22Spy).toHaveBeenCalledTimes(dispBeforeDup + 3));
    await act(async () => {
      await disp22Spy.mock.results[dispBeforeDup + 2].value;
    });
    expect((await tauri.attachmentInfo(dupLocalSid)).verified).toBe(true);
    const dupAcks = ack22Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []));
    expect(dupAcks).toContain(9225);
    expect(dupAcks).toContain(9226);
    expect(dupAcks).toContain(9227);
    disp22Spy.mockRestore();
    ack22Spy.mockRestore();
  }, 60000);

  it("Round-23 regressions (Critical I3 + Important C2/I1/I2/I5): concurrent duplicate manifest in-lock preservation, same-session sync redelivery UI hydration, rename-only preserves kicked members & versioned messages, per-attempt epoch retry re-verify, and pre-manifest cap defers without ACK", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    const roomUrl23 = "https://room-r23-rename.example";
    const roomGroupId23 = stableGroupIdForRoomUrl(roomUrl23);
    const mockRoomFetch23: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "group", name: "R23 Renamed", join_approval: false, version: "1.0" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockRoomFetch23}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round23-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR23", email: "owner23@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const peer23 = await pgp.generateIdentity({ name: "PeerR23", email: "peer23@example.org", passphrase: pass });
    const peer23Fpr = normalizeFpr(peer23.fingerprint);
    let con23!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con23 = await store.addContactFromKey(peer23.publicKey, "PeerR23");
    });

    // 9q-i (Critical I3 + Round-25 Minor): Two concurrent deliveries of the SAME manifest
    // (Call #1 real relay delivery + Call #2 incomplete offline import) race on withFileSlotLock ->
    // pre-delivered OOO chunk 0 is genuinely ACKed over relay first, Call #1 ACKs manifest, Call #2 deterministically waits
    // on outer messageExists before queuing on withFileSlotLock, sees existing in-lock (duplicateManifest, NOT manifestAdded),
    // and MUST NOT delete Call #1's parent message or pre-ACKed chunk 0!
    const dmRoomId23 = `relay-dm:${[myFpr, peer23Fpr].sort().join(":")}`;
    act(() => store.connectRelay("wss://relay-r23-9qi.example"));
    const ws9qi = FakeRelaySocket.last!;
    await act(async () => {
      ws9qi.emit({
        type: "hello",
        server_name: "RelayR23_9qi",
        nonce: "nr23_9qi",
        blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
      });
      await waitFor(() =>
        expect(ws9qi.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
      );
      ws9qi.emit({
        type: "auth_ok",
        token: "tok_r23_9qi",
        queued: 0,
        blob_bypass_enabled: true,
        blob_max_bytes: 64 * 1024 * 1024,
        device_sync_enabled: true,
        device_count: 2,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));
    const ack9qiSpy = vi.spyOn(RelayClient.prototype, "ack");

    const concFid = "23232323232323232323232323230001";
    const concKey = generateFileKey();
    const concPlain = new Uint8Array(2048).fill(0x41);
    const concSha = sha256BytesHex(concPlain);
    const concSid = deriveLocalStorageId(peer23Fpr, concFid, {
      conversationKey: `c:${con23.id}`,
      manifestSha256: concSha,
    });
    const concManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: concFid,
      name: "r23-conc-manifest.bin",
      mime: "application/octet-stream",
      size: concPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: concSha,
      fileKeyB64: b64(concKey),
    };
    const concMsgId = randomMsgId();
    const concCipher = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({
        text: JSON.stringify(concManifest),
        from: peer23Fpr,
        roomId: dmRoomId23,
        msgId: concMsgId,
        recipients: [myFpr],
        ts: Date.now(),
      }),
      store.identity!.publicKey,
      peer23.privateKey,
      pass,
    );
    const concBlocks = splitMessage(concCipher, { msgId: concMsgId }).map((b) => b.text);
    const concChunk0 = encryptFileChunk({
      fileKey: concKey,
      fileId: concFid,
      idx: 0,
      totalChunks: 2,
      fileSha256: concSha,
      plaintext: concPlain.slice(0, 1024),
    });
    const concIncompletePf1 =
      formatOfflineStreamHeader(concBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: concChunk0.nonceB64, ctB64: concChunk0.ctB64 });

    // Deliver OOO chunk 0 via real relay & verify genuine relay ACK (queue_id 9201) BEFORE Call #1 & Call #2 race!
    const concOooMsgId = randomMsgId();
    const concChunk0Frame = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({
        text: JSON.stringify({
          kind: "pigeon-file-chunk",
          v: 1,
          fileId: concFid,
          idx: 0,
          totalChunks: 2,
          nonceB64: concChunk0.nonceB64,
          ctB64: concChunk0.ctB64,
        }),
        from: peer23Fpr,
        roomId: dmRoomId23,
        msgId: concOooMsgId,
        recipients: [myFpr],
        ts: Date.now(),
      }),
      store.identity!.publicKey,
      peer23.privateKey,
      pass,
    );
    const concChunk0Blocks = splitMessage(concChunk0Frame, { msgId: concOooMsgId }).map((b) => b.text);
    act(() => {
      ws9qi.emit({
        type: "message",
        from: peer23Fpr,
        msg_id: concOooMsgId,
        blocks: concChunk0Blocks,
        queue_id: 9201,
        queued_at: Date.now(),
      });
    });
    await waitFor(() =>
      expect(ack9qiSpy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9201),
    );

    // Pause Call #1 (real relay manifest queue_id 9202) inside messageAddIfAbsent while Call #2 deterministically
    // finishes pgp.decryptFrom (0 awaits remain before withFileSlotLock enqueue!) and queues on withFileSlotLock!
    const origMsgAddAbs23 = tauri.messageAddIfAbsent;
    const origDecryptFrom23 = pgp.decryptFrom;
    let releaseCall1Add!: () => void;
    let call1AddPaused = false;
    let decryptFromCompleted23 = 0;
    const decFromSpy23 = vi.spyOn(pgp, "decryptFrom").mockImplementation(async (bin, pub) => {
      const r = await origDecryptFrom23(bin, pub);
      decryptFromCompleted23 += 1;
      return r;
    });
    const pauseCall1Spy = vi.spyOn(tauri, "messageAddIfAbsent").mockImplementation(async (m, ep, tok, opts) => {
      if (m.msgId === concMsgId && !call1AddPaused) {
        call1AddPaused = true;
        await new Promise<void>((resolve) => {
          releaseCall1Add = resolve;
        });
      }
      return origMsgAddAbs23(m, ep, tok, opts);
    });
    act(() => {
      ws9qi.emit({
        type: "message",
        from: peer23Fpr,
        msg_id: concMsgId,
        blocks: concBlocks,
        queue_id: 9202,
        queued_at: Date.now(),
      });
    });
    await waitFor(() => expect(call1AddPaused).toBe(true));
    const decCountBeforeCall2 = decryptFromCompleted23;
    // Start Call #2 (incomplete offline import of the SAME manifest) BEFORE Call #1 finishes messageAddIfAbsent!
    const call2Promise = store.importOfflineEncryptedFile(concIncompletePf1, con23.id).catch((e) => e);
    await waitFor(() => expect(decryptFromCompleted23).toBeGreaterThanOrEqual(decCountBeforeCall2 + 1));
    await Promise.resolve();
    await Promise.resolve();
    releaseCall1Add();
    await waitFor(() =>
      expect(ack9qiSpy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9202),
    );
    pauseCall1Spy.mockRestore();
    decFromSpy23.mockRestore();
    ack9qiSpy.mockRestore();
    const call2Err = await act(async () => call2Promise);
    expect(String(call2Err)).toMatch(/不完整/);
    // Call #1's parent message & pre-ACKed chunk 0 MUST remain intact!
    expect(mock.db.messages.some((m) => m.msgId === concMsgId)).toBe(true);
    expect(mock.db.attChunks.has(`${concSid}:0`)).toBe(true);
    expect(mock.db.fileTransfers.has(concSid)).toBe(true);
    act(() => store.disconnectRelay());

    // 9q-ii (Important I1):
    //   1) Concurrent member kick in DB between groupsList & groupUpsert during rename MUST NOT resurrect kicked member!
    //   2) Concurrent message delete during updateRoomEndpoint commit MUST NOT resurrect deleted message from stale prevGroupMsgs!
    const epRen23 = {
      id: "ep_r23_ren",
      url: roomUrl23,
      secret: "sec23",
      mode: "group" as const,
      name: "R23 OldName",
      transport: "http" as const,
      contactId: null,
      groupId: roomGroupId23,
      expectedPeerFpr: null,
      approvalStatus: null,
      approvalReason: null,
      pendingToken: null,
      pendingNote: null,
      revision: 1,
      wasApproved: true,
      createdAt: Date.now(),
    };
    mock.db.groups.push({
      id: roomGroupId23,
      name: "R23 OldName",
      creator: myFpr,
      members: [myFpr, peer23Fpr],
      membershipUnverified: false,
      createdAt: epRen23.createdAt,
    });
    const delGrpMsgEnc = await pqSession.encryptLocalStringWithSession(null, "to-be-deleted-during-edit", "msg");
    const delGrpMsgId = Math.max(250_000, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: delGrpMsgId,
      contactId: null,
      groupId: roomGroupId23,
      direction: "in",
      body: delGrpMsgEnc,
      msgId: "r23_del_during_edit",
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer23Fpr,
      channel: "room",
      createdAt: Date.now() - 1000,
    });
    mock.db.settings.set(
      "roomEndpoints",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([epRen23]), "endpoints"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.groups.some((g) => g.id === roomGroupId23)).toBe(true));

    // Kick peer23Fpr in DB right after groupsList returns 2 members, BEFORE groupUpsert runs!
    const origGrpsList23 = tauri.groupsList;
    let kickedInDb = false;
    const kickBeforeUpsertSpy = vi.spyOn(tauri, "groupsList").mockImplementation(async () => {
      const res = await origGrpsList23();
      if (!kickedInDb) {
        kickedInDb = true;
        const g = mock.db.groups.find((x) => x.id === roomGroupId23);
        if (g) g.members = [myFpr];
      }
      return res;
    });
    await act(async () => {
      await store.updateRoomEndpoint(epRen23.id, {
        url: roomUrl23,
        secret: "sec23_new",
        name: "R23 Renamed",
      });
    });
    kickBeforeUpsertSpy.mockRestore();
    expect(kickedInDb).toBe(true);
    expect(mock.db.groups.find((g) => g.id === roomGroupId23)?.name).toBe("R23 Renamed");
    expect(mock.db.groups.find((g) => g.id === roomGroupId23)?.members).toEqual([myFpr]);

    // Same-name edit while a message in the group is concurrently deleted (bumping refreshStateVersionRef) -> stale prevGroupMsgs MUST be discarded and deleted message MUST NOT resurrect!
    const tmpPeer23 = await pgp.generateIdentity({ name: "TmpPeer23", email: "tmp23@example.org", passphrase: pass });
    let tmpCon23!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      tmpCon23 = await store.addContactFromKey(tmpPeer23.publicKey, "TmpPeer23");
    });
    const origBatch23 = tauri.settingsBatchSetGuarded;
    let deletedMsgDuringEdit = false;
    const delMsgDuringEditSpy = vi.spyOn(tauri, "settingsBatchSetGuarded").mockImplementation(async (entries, ep, adv) => {
      const r = await origBatch23(entries, ep, adv);
      if (!deletedMsgDuringEdit && entries.some((e) => e.key === "roomEndpoints")) {
        deletedMsgDuringEdit = true;
        await tauri.messageDelete(delGrpMsgId);
        // Trigger real refreshStateVersionRef increment (concurrent deletion) & refresh live messagesRef without holding endpoint write lock
        await store.deleteContact(tmpCon23.id);
        await store.refresh();
      }
      return r;
    });
    await act(async () => {
      await store.updateRoomEndpoint(epRen23.id, {
        url: roomUrl23,
        secret: "sec23_same",
        name: "R23 Renamed",
      });
    });
    delMsgDuringEditSpy.mockRestore();
    expect(deletedMsgDuringEdit).toBe(true);
    expect((store.messages[roomGroupId23] ?? []).some((m) => m.id === delGrpMsgId)).toBe(false);

    // 9q-iii (Important C2 same-session redelivery + Important I5 pre-manifest cap no-ACK):
    const connectRelay23 = async (token: string) => {
      act(() => store.connectRelay("wss://relay-r23.example"));
      const ws = FakeRelaySocket.last!;
      let bundle: BundleV2 | undefined;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR23",
          nonce: `nr23_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") bundle = JSON.parse(authFrame.bundle) as BundleV2;
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          device_sync_enabled: true,
          device_count: 2,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };
    const { ws: ws23a, bundle: b23a } = await connectRelay23("tok_r23_a");
    const bundle23 = b23a!;
    const sealSync23 = async (p: SyncPayload) => {
      const mid = randomMsgId();
      const s = await pqSession.sealV2WithActive(encodeSyncPayload(p), myFpr, [{ fpr: myFpr, bundle: bundle23 }], {
        bundle: bundle23,
        ctx: { roomId: selfSyncRoomId(myFpr), msgId: mid, recipients: [myFpr] },
      });
      return {
        mid,
        blocks: splitMessageForNetwork(sealToBytes(s), DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId: mid,
        }).map((b) => b.text),
      };
    };

    // Important C2: Disconnect relay while fileTransferUpsert pauses (same unlocked session!), then reconnect & redeliver ->
    // messageAddIfAbsent returns inserted=false, MUST hydrate into live store.messages BEFORE ACKing!
    const redelFid = "23232323232323232323232323230002";
    const redelMeta = await sealSync23({
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "dev_r23_redel",
      targetType: "dm",
      peerFpr: peer23Fpr,
      msgId: "r23_same_session_redel_msg",
      attachment: {
        fileId: redelFid,
        name: "redel-ui.png",
        mime: "image/png",
        size: 32,
        sha256: "f".repeat(64),
        totalChunks: 1,
      },
      createdAt: Date.now(),
      hasInlineImageSync: true,
      fileKeyB64: b64(generateFileKey()),
    });
    const origFtUpsert23 = tauri.fileTransferUpsert;
    let releaseRedelUpsert!: () => void;
    let redelUpsertPaused = false;
    const pauseRedelSpy = vi.spyOn(tauri, "fileTransferUpsert").mockImplementation(async (rec, ep, tok) => {
      const r = await origFtUpsert23(rec, ep, tok);
      if (rec.fileId === redelFid && !redelUpsertPaused) {
        redelUpsertPaused = true;
        await new Promise<void>((resolve) => {
          releaseRedelUpsert = resolve;
        });
      }
      return r;
    });
    const disp23Spy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    const ack23Spy = vi.spyOn(RelayClient.prototype, "ack");
    act(() => {
      ws23a.emit({ type: "sync_message", from_device_id: "dev_r23_redel", msg_id: redelMeta.mid, blocks: redelMeta.blocks, queue_id: 9231 });
    });
    await waitFor(() => expect(redelUpsertPaused).toBe(true));
    pauseRedelSpy.mockRestore();
    // Same-session relay disconnect BEFORE fileTransferUpsert resolves -> old handler exits without insertMessageSorted & without ACK!
    act(() => store.disconnectRelay());
    releaseRedelUpsert();
    await act(async () => {
      await disp23Spy.mock.results[0].value;
    });
    expect((store.messages[String(con23.id)] ?? []).some((m) => m.msgId === "r23_same_session_redel_msg")).toBe(false);
    expect(ack23Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9231);

    // Reconnect in SAME unlocked session & redeliver:
    //   1) First inject strict decrypt failure on existing DB row -> MUST NOT insert ciphertext into UI & MUST NOT ACK 9232!
    const { ws: ws23b } = await connectRelay23("tok_r23_b");
    const origDecLocal23 = pqSession.decryptLocalStringWithSession;
    const failRedelDecSpy = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (scope === "msg") throw new Error("transient decrypt failure");
      return origDecLocal23(h, stored, scope, opts);
    });
    const dispBeforeRedelFail = disp23Spy.mock.calls.length;
    act(() => {
      ws23b.emit({ type: "sync_message", from_device_id: "dev_r23_redel", msg_id: redelMeta.mid, blocks: redelMeta.blocks, queue_id: 9232 });
    });
    await waitFor(() => expect(disp23Spy).toHaveBeenCalledTimes(dispBeforeRedelFail + 1));
    await act(async () => {
      await disp23Spy.mock.results[dispBeforeRedelFail].value;
    });
    failRedelDecSpy.mockRestore();
    expect((store.messages[String(con23.id)] ?? []).some((m) => m.msgId === "r23_same_session_redel_msg")).toBe(false);
    expect(ack23Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9232);

    //   2) Retry once decrypt succeeds -> DB already has row (inserted=false), MUST hydrate decrypted attachment body into UI & ACK 9233!
    const dispBeforeRedel2 = disp23Spy.mock.calls.length;
    act(() => {
      ws23b.emit({ type: "sync_message", from_device_id: "dev_r23_redel", msg_id: redelMeta.mid, blocks: redelMeta.blocks, queue_id: 9233 });
    });
    await waitFor(() => expect(disp23Spy).toHaveBeenCalledTimes(dispBeforeRedel2 + 1));
    await act(async () => {
      await disp23Spy.mock.results[dispBeforeRedel2].value;
    });
    const hydratedRedelMsg = (store.messages[String(con23.id)] ?? []).find((m) => m.msgId === "r23_same_session_redel_msg");
    expect(hydratedRedelMsg).toBeTruthy();
    expect(isLocalEncryptedString(hydratedRedelMsg!.body)).toBe(false);
    expect(parseAttachmentMessage(hydratedRedelMsg!.body)?.fileId).toBe(redelFid);
    expect(ack23Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9233);

    // Important I5: 17th distinct pre-manifest sync-img file (exceeding MAX_INFLIGHT_SYNC_IMAGES=16) MUST defer WITHOUT ACKing!
    ack23Spy.mockClear();
    const dispBeforeCap = disp23Spy.mock.calls.length;
    for (let i = 0; i < 17; i++) {
      const capFid = `232323232323232323232323232301${String(i).padStart(2, "0")}`;
      const f = await sealSync23({
        v: 1,
        kind: "pigeon-sync-img-chunk",
        originDeviceId: "dev_r23_cap",
        fileId: capFid,
        storageKey: capFid,
        idx: 0,
        totalChunks: 2,
        fileSha256: "a".repeat(64),
        nonceB64: b64(new Uint8Array(24).fill(i + 1)),
        ctB64: b64(new Uint8Array(32).fill(i + 1)),
      });
      act(() => {
        ws23b.emit({ type: "sync_message", from_device_id: "dev_r23_cap", msg_id: f.mid, blocks: f.blocks, queue_id: 9300 + i });
      });
    }
    await waitFor(() => expect(disp23Spy).toHaveBeenCalledTimes(dispBeforeCap + 17));
    await act(async () => {
      await Promise.all(disp23Spy.mock.results.slice(dispBeforeCap).map((r) => r.value));
    });
    expect(ack23Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9316);
    disp23Spy.mockRestore();
    ack23Spy.mockRestore();
  }, 60000);

  it("Round-24 regressions (Critical 1..3 + Important I2): msgId=0 unlocked transfer creates missing parent message on redelivery, OOO-drained non-exclusive slot survives incomplete offline import, updateRoomEndpoint second read crossing lock never overwrites locked/next session endpoints, and fileTransferDelete failure halts rollback without deleting parent message", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    const roomUrl24 = "https://room-r24-lock.example";
    const roomGroupId24 = stableGroupIdForRoomUrl(roomUrl24);
    const mockRoomFetch24: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/health")) {
        return new Response(
          JSON.stringify({ ok: true, kind: "pigeon-room", mode: "group", name: "R24 Room", join_approval: false, version: "1.0" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    };
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider allowInsecureRoomUrls roomFetch={mockRoomFetch24}>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round24-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR24", email: "owner24@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const peer24 = await pgp.generateIdentity({ name: "PeerR24", email: "peer24@example.org", passphrase: pass });
    const peer24Fpr = normalizeFpr(peer24.fingerprint);
    let con24!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con24 = await store.addContactFromKey(peer24.publicKey, "PeerR24");
    });

    // 9r-i (Critical 1): Interrupted transfer persisted with msgId=0 & no DB parent message, recovered on unlock ->
    // redelivered manifest MUST create the missing parent message row instead of falsely returning existing & ACKing without parent!
    const orphanFid = "24242424242424242424242424240001";
    const orphanKey = generateFileKey();
    const orphanPlain = new Uint8Array(2048).fill(0x55);
    const orphanSha = sha256BytesHex(orphanPlain);
    const orphanSid = deriveLocalStorageId(peer24Fpr, orphanFid, {
      conversationKey: `c:${con24.id}`,
      manifestSha256: orphanSha,
    });
    const orphanManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: orphanFid,
      name: "r24-msgid0.bin",
      mime: "application/octet-stream",
      size: orphanPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: orphanSha,
      fileKeyB64: b64(orphanKey),
    };
    const orphanCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(orphanManifest),
      store.identity!.publicKey,
      peer24.privateKey,
      pass,
    );
    const orphanMsgId = randomMsgId();
    const orphanBlocks = splitMessage(orphanCipher, { msgId: orphanMsgId }).map((b) => b.text).join("\n\n");
    // Pre-persist chunk 0 + msgId=0 transfer (simulating crash after initial fileTransferUpsert before messageAddIfAbsent)
    const encOrph0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, orphanSid, 0, orphanPlain.slice(0, 1024), 2);
    await tauri.attachmentPutChunk(orphanSid, 0, b64(encOrph0));
    await tauri.fileTransferUpsert({
      storageId: orphanSid,
      fileId: orphanFid,
      senderFpr: peer24Fpr,
      direction: "in",
      contactId: con24.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: orphanManifest,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(con24.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    // Lock & unlock so prepareUnlockedWorkspace loads orphanSid into incomingFilesRef with msgId=0
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    expect(mock.db.messages.some((m) => m.msgId === orphanMsgId)).toBe(false);
    const redelOrphRep = await act(async () => store.receivePaste(orphanBlocks, con24.id));
    expect(redelOrphRep.errors).toHaveLength(0);
    expect(redelOrphRep.manifestAdded?.storageId).toBe(orphanSid);
    // Parent message row MUST now exist in DB & UI, and previously persisted chunk 0 MUST still be preserved!
    expect(mock.db.messages.some((m) => m.msgId === orphanMsgId)).toBe(true);
    expect((store.messages[String(con24.id)] ?? []).some((m) => m.msgId === orphanMsgId)).toBe(true);
    expect(mock.db.attChunks.has(`${orphanSid}:0`)).toBe(true);

    // 9r-ii (Critical 2): OOO chunk 0 arrives & is persisted/ACKed -> user imports incomplete offline .pigeon-file (manifest + chunk 0, missing chunk 1) ->
    // drainBufferedOoo marks non-exclusive external progress, onChunk accepts chunk 0 idempotently, and incomplete rollback MUST preserve parent message, transfer & chunk 0!
    const oooNonExFid = "24242424242424242424242424240002";
    const oooNonExKey = generateFileKey();
    const oooNonExPlain = new Uint8Array(2048).fill(0x66);
    const oooNonExSha = sha256BytesHex(oooNonExPlain);
    const oooNonExSid = deriveLocalStorageId(peer24Fpr, oooNonExFid, {
      conversationKey: `c:${con24.id}`,
      manifestSha256: oooNonExSha,
    });
    const oooNonExManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: oooNonExFid,
      name: "r24-ooo-nonex.bin",
      mime: "application/octet-stream",
      size: oooNonExPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: oooNonExSha,
      fileKeyB64: b64(oooNonExKey),
    };
    const oooNonExChunk0 = encryptFileChunk({
      fileKey: oooNonExKey,
      fileId: oooNonExFid,
      idx: 0,
      totalChunks: 2,
      fileSha256: oooNonExSha,
      plaintext: oooNonExPlain.slice(0, 1024),
    });
    const oooChunkFrame = await pgp.encryptAndSignWithKey(
      JSON.stringify({
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: oooNonExFid,
        idx: 0,
        totalChunks: 2,
        nonceB64: oooNonExChunk0.nonceB64,
        ctB64: oooNonExChunk0.ctB64,
      }),
      store.identity!.publicKey,
      peer24.privateKey,
      pass,
    );
    const oooChunkRep = await act(async () =>
      store.receivePaste(splitMessage(oooChunkFrame, { msgId: randomMsgId() }).map((b) => b.text).join("\n\n"), con24.id),
    );
    expect(oooChunkRep.errors).toHaveLength(0);
    const oooManCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(oooNonExManifest),
      store.identity!.publicKey,
      peer24.privateKey,
      pass,
    );
    const oooManMsgId = randomMsgId();
    const oooManBlocks = splitMessage(oooManCipher, { msgId: oooManMsgId }).map((b) => b.text);
    const oooIncompletePf1 =
      formatOfflineStreamHeader(oooManBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: oooNonExChunk0.nonceB64, ctB64: oooNonExChunk0.ctB64 });
    let oooImpErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(oooIncompletePf1, con24.id);
      } catch (e) {
        oooImpErr = e;
      }
    });
    expect(String(oooImpErr)).toMatch(/不完整/);
    // Non-exclusive slot with drained OOO chunk 0 MUST survive intact (parent message, transfer, chunk 0 preserved!)
    expect(mock.db.messages.some((m) => m.msgId === oooManMsgId)).toBe(true);
    expect(mock.db.fileTransfers.has(oooNonExSid)).toBe(true);
    expect(mock.db.attChunks.has(`${oooNonExSid}:0`)).toBe(true);

    // 9r-iii (Important I2): When fileTransferDelete fails inside rollbackIncompleteImport, rollback MUST halt immediately
    // WITHOUT calling attachmentDelete or messageDelete!
    const ftFailFid = "24242424242424242424242424240003";
    const ftFailKey = generateFileKey();
    const ftFailPlain = new Uint8Array(2048).fill(0x77);
    const ftFailSha = sha256BytesHex(ftFailPlain);
    const ftFailSid = deriveLocalStorageId(peer24Fpr, ftFailFid, {
      conversationKey: `c:${con24.id}`,
      manifestSha256: ftFailSha,
    });
    const ftFailManifest = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: ftFailFid,
      name: "r24-ftfail.bin",
      mime: "application/octet-stream",
      size: ftFailPlain.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: ftFailSha,
      fileKeyB64: b64(ftFailKey),
    };
    const ftFailCipher = await pgp.encryptAndSignWithKey(
      JSON.stringify(ftFailManifest),
      store.identity!.publicKey,
      peer24.privateKey,
      pass,
    );
    const ftFailMsgId = randomMsgId();
    const ftFailBlocks = splitMessage(ftFailCipher, { msgId: ftFailMsgId }).map((b) => b.text);
    const ftFailC0 = encryptFileChunk({
      fileKey: ftFailKey,
      fileId: ftFailFid,
      idx: 0,
      totalChunks: 2,
      fileSha256: ftFailSha,
      plaintext: ftFailPlain.slice(0, 1024),
    });
    const ftFailPf1 =
      formatOfflineStreamHeader(ftFailBlocks) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: ftFailC0.nonceB64, ctB64: ftFailC0.ctB64 });
    const failFtDelSpy = vi.spyOn(tauri, "fileTransferDelete").mockRejectedValueOnce(new Error("io error deleting transfer"));
    const attDelFtFailSpy = vi.spyOn(tauri, "attachmentDelete");
    const msgDelFtFailSpy = vi.spyOn(tauri, "messageDelete");
    let ftFailImpErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(ftFailPf1, con24.id);
      } catch (e) {
        ftFailImpErr = e;
      }
    });
    failFtDelSpy.mockRestore();
    expect(String(ftFailImpErr)).toMatch(/不完整/);
    expect(attDelFtFailSpy).not.toHaveBeenCalledWith(ftFailSid, expect.anything(), expect.anything());
    expect(msgDelFtFailSpy).not.toHaveBeenCalled();
    expect(mock.db.messages.some((m) => m.msgId === ftFailMsgId)).toBe(true);
    attDelFtFailSpy.mockRestore();
    msgDelFtFailSpy.mockRestore();

    // 9r-iv (Critical 3): updateRoomEndpoint second async messagesListByGroup crossing lock() MUST NOT write old endpoints/tokens into locked state!
    const epLock24 = {
      id: "ep_r24_lock",
      url: roomUrl24,
      secret: "sec24",
      mode: "group" as const,
      name: "R24 Room",
      transport: "http" as const,
      contactId: null,
      groupId: null,
      expectedPeerFpr: null,
      approvalStatus: null,
      approvalReason: null,
      pendingToken: null,
      pendingNote: null,
      revision: 1,
      wasApproved: true,
      createdAt: Date.now(),
    };
    mock.db.settings.set(
      "roomEndpoints",
      await pqSession.encryptLocalStringWithSession(null, JSON.stringify([epLock24]), "endpoints"),
    );
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.roomEndpoints.some((e) => e.id === epLock24.id)).toBe(true));
    // Trigger the second messagesListByGroup branch by deleting a temporary contact during settingsBatchSetGuarded
    // while roomGroupId24 is absent from messagesRef!
    const tmpPeer24 = await pgp.generateIdentity({ name: "TmpPeer24", email: "tmp24@example.org", passphrase: pass });
    let tmpCon24!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      tmpCon24 = await store.addContactFromKey(tmpPeer24.publicKey, "TmpPeer24");
    });
    const origBatch24 = tauri.settingsBatchSetGuarded;
    const origMsgsGrp24 = tauri.messagesListByGroup;
    let releaseSecondRead!: () => void;
    let secondReadPaused = false;
    let batchDone = false;
    const batchBumpSpy24 = vi.spyOn(tauri, "settingsBatchSetGuarded").mockImplementation(async (entries, ep, adv) => {
      if (!batchDone && entries.some((e) => e.key === "roomEndpoints")) {
        batchDone = true;
        // Delete temporary contact BEFORE batch commits so workspaceEpoch stays consistent while refreshStateVersionRef advances!
        await store.deleteContact(tmpCon24.id);
      }
      return origBatch24(entries, ep, adv);
    });
    const secondReadSpy24 = vi.spyOn(tauri, "messagesListByGroup").mockImplementation(async (gid) => {
      if (gid === roomGroupId24 && batchDone && !secondReadPaused) {
        secondReadPaused = true;
        await new Promise<void>((resolve) => {
          releaseSecondRead = resolve;
        });
      }
      return origMsgsGrp24(gid);
    });
    let editDone24 = false;
    let editErr24: unknown = null;
    const editPromise24 = store
      .updateRoomEndpoint(epLock24.id, {
        url: roomUrl24,
        secret: "sec24_updated",
        name: "R24 Room",
      })
      .then(() => {
        editDone24 = true;
      })
      .catch((e) => {
        editErr24 = e;
      });
    await waitFor(() => {
      if (editErr24) throw editErr24;
      if (editDone24 && !secondReadPaused) {
        throw new Error(
          `editDone24=true without secondReadPaused! batchDone=${batchDone} hasGrpMsgs=${String(store.messages[roomGroupId24] !== undefined)}`,
        );
      }
      expect(secondReadPaused).toBe(true);
    });
    // Lock BEFORE secondRead resolves -> store.roomEndpoints is cleared; releasing secondRead MUST NOT repopulate store.roomEndpoints!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    expect(store.roomEndpoints).toHaveLength(0);
    releaseSecondRead();
    await act(async () => {
      await editPromise24;
    });
    batchBumpSpy24.mockRestore();
    secondReadSpy24.mockRestore();
    expect(store.unlocked).toBe(false);
    expect(store.roomEndpoints).toHaveLength(0);
  }, 60000);

  it("Round-25 regressions (Critical 1..2 + Important C2, I2): msgId=0 unlock never auto-drains/finalizes without parent, completed-on-disk manifest creates missing parent before ACK, network duplicate manifest marks offline slot non-exclusive, ensureSyncAttachmentInUi replaces ciphertext row before ACK, and rollbackIncompleteImport restores resumable checkpoints on attachmentDelete/messageDelete failure", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round25-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR25", email: "owner25@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const peer25 = await pgp.generateIdentity({ name: "PeerR25", email: "peer25@example.org", passphrase: pass });
    const peer25Fpr = normalizeFpr(peer25.fingerprint);
    let con25!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con25 = await store.addContactFromKey(peer25.publicKey, "PeerR25");
    });
    const dmRoomId25 = `relay-dm:${[myFpr, peer25Fpr].sort().join(":")}`;

    const connectRelay25 = async (token: string) => {
      act(() => store.connectRelay("wss://relay-r25.example"));
      const ws = FakeRelaySocket.last!;
      let bundle: BundleV2 | undefined;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR25",
          nonce: `nr25_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        const authFrame = ws.sent.find((f) => f.type === "auth" || f.type === "register" || f.type === "resume")!;
        if (typeof authFrame.bundle === "string") bundle = JSON.parse(authFrame.bundle) as BundleV2;
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          device_sync_enabled: true,
          device_count: 2,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return { ws, bundle };
    };

    // 9s-i (A) Critical 1: Unlocked msgId=0 transfer with chunk 0 on disk + pending-ooo chunk 1 MUST NOT auto-drain or auto-finalize on unlock;
    // when manifest redelivers over relay, it MUST create the parent row, drain chunk 1, finalize/verify, AND ACK!
    const fidA = "25252525252525252525252525250001";
    const keyA = generateFileKey();
    const plainA = new Uint8Array(2048);
    plainA.fill(0x11, 0, 1024);
    plainA.fill(0x22, 1024, 2048);
    const shaA = sha256BytesHex(plainA);
    const sidA = deriveLocalStorageId(peer25Fpr, fidA, {
      conversationKey: `c:${con25.id}`,
      manifestSha256: shaA,
    });
    const oooKeyA = deriveLocalStorageId(peer25Fpr, fidA, { conversationKey: `c:${con25.id}` });
    const manA = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidA,
      name: "r25-msgid0-ooo.bin",
      mime: "application/octet-stream",
      size: plainA.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaA,
      fileKeyB64: b64(keyA),
    };
    const chunkA1 = encryptFileChunk({
      fileKey: keyA,
      fileId: fidA,
      idx: 1,
      totalChunks: 2,
      fileSha256: shaA,
      plaintext: plainA.slice(1024, 2048),
    });
    const encDiskA0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidA, 0, plainA.slice(0, 1024), 2);
    await tauri.attachmentPutChunk(sidA, 0, b64(encDiskA0));
    await tauri.fileTransferUpsert({
      storageId: sidA,
      fileId: fidA,
      senderFpr: peer25Fpr,
      direction: "in",
      contactId: con25.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manA,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(con25.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const oooChunkA1Payload = {
      kind: "pigeon-file-chunk" as const,
      v: 1 as const,
      fileId: fidA,
      idx: 1,
      totalChunks: 2,
      nonceB64: chunkA1.nonceB64,
      ctB64: chunkA1.ctB64,
    };
    await tauri.fileTransferUpsert({
      storageId: `ooo_${oooKeyA}:1:r25tag`,
      fileId: fidA,
      senderFpr: peer25Fpr,
      direction: "in",
      contactId: con25.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({ oooKey: oooKeyA, chunk: oooChunkA1Payload }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });

    // Lock & unlock: MUST NOT auto-drain OOO chunk 1 or auto-finalize sidA while msgId=0!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mock.db.attVerified.has(sidA)).toBe(false);
    expect(mock.db.fileTransfers.has(sidA)).toBe(true);
    expect(mock.db.messages).toHaveLength(0);

    // Connect relay & redeliver manifest A -> MUST create parent row, drain chunk 1, verify sidA, and ACK 9501!
    const { ws: ws25a, bundle: bundle25 } = await connectRelay25("tok_r25_a");
    const ack25Spy = vi.spyOn(RelayClient.prototype, "ack");
    const manMsgIdA = randomMsgId();
    const cipherA = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({
        text: JSON.stringify(manA),
        from: peer25Fpr,
        roomId: dmRoomId25,
        msgId: manMsgIdA,
        recipients: [myFpr],
        ts: Date.now(),
      }),
      store.identity!.publicKey,
      peer25.privateKey,
      pass,
    );
    act(() => {
      ws25a.emit({
        type: "message",
        from: peer25Fpr,
        msg_id: manMsgIdA,
        blocks: splitMessage(cipherA, { msgId: manMsgIdA }).map((b) => b.text),
        queue_id: 9501,
        queued_at: Date.now(),
      });
    });
    await waitFor(() =>
      expect(ack25Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9501),
    );
    expect(mock.db.messages.some((m) => m.msgId === manMsgIdA)).toBe(true);
    const uiMsgA = (store.messages[String(con25.id)] ?? []).find((m) => m.msgId === manMsgIdA);
    expect(uiMsgA).toBeTruthy();
    expect(parseAttachmentMessage(uiMsgA!.body)?.fileId).toBe(fidA);
    expect(mock.db.attVerified.has(sidA)).toBe(true);
    expect(mock.db.fileTransfers.has(sidA)).toBe(false);

    // 9s-i (B) Critical 1: Already-verified file on disk with NO DB parent message ->
    // redelivered manifest MUST create missing parent row in DB & UI BEFORE ACKing 9502!
    const fidB = "25252525252525252525252525250002";
    const keyB = generateFileKey();
    const plainB = new Uint8Array(1024).fill(0x33);
    const shaB = sha256BytesHex(plainB);
    const sidB = deriveLocalStorageId(peer25Fpr, fidB, {
      conversationKey: `c:${con25.id}`,
      manifestSha256: shaB,
    });
    const manB = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidB,
      name: "r25-verified-no-parent.bin",
      mime: "application/octet-stream",
      size: plainB.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaB,
      fileKeyB64: b64(keyB),
    };
    const encDiskB0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidB, 0, plainB, 1);
    await tauri.attachmentPutChunk(sidB, 0, b64(encDiskB0));
    await tauri.attachmentAssemble(sidB, 1);
    await tauri.attachmentMarkVerified(sidB, { format: "pga2", plainSize: plainB.byteLength, sha256: shaB, totalChunks: 1 });
    const manMsgIdB = randomMsgId();
    expect(mock.db.messages.some((m) => m.msgId === manMsgIdB)).toBe(false);
    const cipherB = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({
        text: JSON.stringify(manB),
        from: peer25Fpr,
        roomId: dmRoomId25,
        msgId: manMsgIdB,
        recipients: [myFpr],
        ts: Date.now(),
      }),
      store.identity!.publicKey,
      peer25.privateKey,
      pass,
    );
    act(() => {
      ws25a.emit({
        type: "message",
        from: peer25Fpr,
        msg_id: manMsgIdB,
        blocks: splitMessage(cipherB, { msgId: manMsgIdB }).map((b) => b.text),
        queue_id: 9502,
        queued_at: Date.now(),
      });
    });
    await waitFor(() =>
      expect(ack25Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9502),
    );
    expect(mock.db.messages.some((m) => m.msgId === manMsgIdB)).toBe(true);
    const uiMsgB = (store.messages[String(con25.id)] ?? []).find((m) => m.msgId === manMsgIdB);
    expect(uiMsgB).toBeTruthy();
    expect(parseAttachmentMessage(uiMsgB!.body)?.fileId).toBe(fidB);

    // 9s-ii (Critical 2): Offline incomplete import creates slot first -> network duplicate manifest arrives & ACKs
    // BEFORE any network chunk -> marks slot non-exclusive inside withFileSlotLock -> offline rollback MUST keep parent & slot!
    const fidC = "25252525252525252525252525250003";
    const keyC = generateFileKey();
    const plainC = new Uint8Array(2048).fill(0x44);
    const shaC = sha256BytesHex(plainC);
    const sidC = deriveLocalStorageId(peer25Fpr, fidC, {
      conversationKey: `c:${con25.id}`,
      manifestSha256: shaC,
    });
    const manC = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidC,
      name: "r25-net-takeover.bin",
      mime: "application/octet-stream",
      size: plainC.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaC,
      fileKeyB64: b64(keyC),
    };
    const manMsgIdC = randomMsgId();
    const cipherC = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({
        text: JSON.stringify(manC),
        from: peer25Fpr,
        roomId: dmRoomId25,
        msgId: manMsgIdC,
        recipients: [myFpr],
        ts: Date.now(),
      }),
      store.identity!.publicKey,
      peer25.privateKey,
      pass,
    );
    const blocksC = splitMessage(cipherC, { msgId: manMsgIdC }).map((b) => b.text);
    const chunkC0 = encryptFileChunk({
      fileKey: keyC,
      fileId: fidC,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaC,
      plaintext: plainC.slice(0, 1024),
    });
    const incompletePf1C =
      formatOfflineStreamHeader(blocksC) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkC0.nonceB64, ctB64: chunkC0.ctB64 });
    const origPutChunk25 = tauri.attachmentPutChunk;
    let releaseOfflineChunk0!: () => void;
    let offlineChunk0Paused = false;
    const pauseOfflineChunk0Spy = vi.spyOn(tauri, "attachmentPutChunk").mockImplementation(async (sid, idx, data, ep, tok) => {
      const r = await origPutChunk25(sid, idx, data, ep, tok);
      if (sid === sidC && idx === 0 && !offlineChunk0Paused) {
        offlineChunk0Paused = true;
        await new Promise<void>((resolve) => {
          releaseOfflineChunk0 = resolve;
        });
      }
      return r;
    });
    const offlineImpC = store.importOfflineEncryptedFile(incompletePf1C, con25.id).catch((e) => e);
    await waitFor(() => expect(offlineChunk0Paused).toBe(true));
    // Deterministically queue network duplicate manifest (ZERO network chunks!) onto withFileSlotLock(sidC)
    // BEFORE releasing chunk 0 -> FIFO slot lock guarantees network takeover runs BEFORE rollbackIncompleteImport!
    const origDecryptFrom25 = pgp.decryptFrom;
    let netManCDecrypted = false;
    const decSpyC = vi.spyOn(pgp, "decryptFrom").mockImplementation(async (bin, pub) => {
      const r = await origDecryptFrom25(bin, pub);
      netManCDecrypted = true;
      return r;
    });
    act(() => {
      ws25a.emit({
        type: "message",
        from: peer25Fpr,
        msg_id: manMsgIdC,
        blocks: blocksC,
        queue_id: 9503,
        queued_at: Date.now(),
      });
    });
    await waitFor(() => expect(netManCDecrypted).toBe(true));
    decSpyC.mockRestore();
    await Promise.resolve();
    await Promise.resolve();
    releaseOfflineChunk0();
    pauseOfflineChunk0Spy.mockRestore();
    const impCErr = await act(async () => offlineImpC);
    expect(String(impCErr)).toMatch(/不完整/);
    await waitFor(() =>
      expect(ack25Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9503),
    );
    // Parent message, file_transfers checkpoint, AND chunk 0 MUST survive rollback (non-exclusive network takeover)!
    expect(mock.db.messages.some((m) => m.msgId === manMsgIdC)).toBe(true);
    expect(mock.db.fileTransfers.has(sidC)).toBe(true);
    expect(mock.db.attChunks.has(`${sidC}:0`)).toBe(true);

    // 9s-iii (Important C2): ensureSyncAttachmentInUi encountering an existing undecrypted pgl1: ciphertext row in store.messages
    // MUST NOT short-circuit ACK; must defer on decrypt failure and replace ciphertext with decrypted plaintext in-place before ACKing!
    const syncFid25 = "25252525252525252525252525250004";
    const syncMsgId25 = "r25_sync_ciphertext_ui_row";
    const syncPlainBody25 = encodeAttachmentMessage({
      fileId: syncFid25,
      storageId: syncFid25,
      name: "r25-sync-cipher.png",
      mime: "image/png",
      size: 64,
      sha256: "e".repeat(64),
      totalChunks: 1,
    });
    const syncEncBody25 = await pqSession.encryptLocalStringWithSession(null, syncPlainBody25, "msg");
    const syncRowId25 = Math.max(300_000, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: syncRowId25,
      contactId: con25.id,
      groupId: null,
      direction: "out",
      body: syncEncBody25,
      msgId: syncMsgId25,
      blocks: [],
      signatureOk: true,
      status: "sent",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    // Fail decrypt for syncEncBody25 during unlock so store.messages[String(con25.id)] literally holds the pgl1: ciphertext row!
    const origDecBatch25 = pqSession.decryptLocalStringsBatchWithSession;
    const origDecSingle25 = pqSession.decryptLocalStringWithSession;
    const failBatch25 = vi.spyOn(pqSession, "decryptLocalStringsBatchWithSession").mockImplementation(async (h, items) => {
      if (items.some((it) => it.stored === syncEncBody25)) throw new Error("transient batch decrypt fail");
      return origDecBatch25(h, items);
    });
    const failSingle25 = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === syncEncBody25 && scope === "msg") throw new Error("transient single decrypt fail");
      return origDecSingle25(h, stored, scope, opts);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const cipherUiRow = (store.messages[String(con25.id)] ?? []).find((m) => m.msgId === syncMsgId25);
    expect(cipherUiRow).toBeTruthy();
    expect(isLocalEncryptedString(cipherUiRow!.body)).toBe(true);

    const { ws: ws25b, bundle: b25b } = await connectRelay25("tok_r25_b");
    const activeBundle25 = b25b ?? bundle25!;
    const sealSync25 = async (p: SyncPayload) => {
      const mid = randomMsgId();
      const s = await pqSession.sealV2WithActive(encodeSyncPayload(p), myFpr, [{ fpr: myFpr, bundle: activeBundle25 }], {
        bundle: activeBundle25,
        ctx: { roomId: selfSyncRoomId(myFpr), msgId: mid, recipients: [myFpr] },
      });
      return {
        mid,
        blocks: splitMessageForNetwork(sealToBytes(s), DEFAULT_RELAY_BLOCK_LIMITS, {
          preferredChunkSize: NET_FILE_BLOCK_SIZE,
          msgId: mid,
        }).map((b) => b.text),
      };
    };
    const syncPayload25 = await sealSync25({
      v: 1,
      kind: "pigeon-sync-out-attachment",
      originDeviceId: "dev_r25_sync",
      targetType: "dm",
      peerFpr: peer25Fpr,
      msgId: syncMsgId25,
      attachment: {
        fileId: syncFid25,
        name: "r25-sync-cipher.png",
        mime: "image/png",
        size: 64,
        sha256: "e".repeat(64),
        totalChunks: 1,
      },
      createdAt: Date.now(),
      hasInlineImageSync: false,
    });
    const disp25Spy = vi.spyOn(RelayClient.prototype, "dispatchSyncMessage");
    // 1) While decrypt is still failing -> MUST NOT short-circuit ACK 9504!
    act(() => {
      ws25b.emit({
        type: "sync_message",
        from_device_id: "dev_r25_sync",
        msg_id: syncPayload25.mid,
        blocks: syncPayload25.blocks,
        queue_id: 9504,
      });
    });
    await waitFor(() => expect(disp25Spy).toHaveBeenCalledTimes(1));
    await act(async () => {
      await disp25Spy.mock.results[0].value;
    });
    expect(ack25Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9504);
    expect(isLocalEncryptedString((store.messages[String(con25.id)] ?? []).find((m) => m.msgId === syncMsgId25)?.body)).toBe(true);

    // 2) Restore decrypt & redeliver -> MUST replace ciphertext row in-place with plaintext AND ACK 9505!
    failBatch25.mockRestore();
    failSingle25.mockRestore();
    act(() => {
      ws25b.emit({
        type: "sync_message",
        from_device_id: "dev_r25_sync",
        msg_id: syncPayload25.mid,
        blocks: syncPayload25.blocks,
        queue_id: 9505,
      });
    });
    await waitFor(() => expect(disp25Spy).toHaveBeenCalledTimes(2));
    await act(async () => {
      await disp25Spy.mock.results[1].value;
    });
    const replacedUiRow = (store.messages[String(con25.id)] ?? []).find((m) => m.msgId === syncMsgId25);
    expect(replacedUiRow).toBeTruthy();
    expect(isLocalEncryptedString(replacedUiRow!.body)).toBe(false);
    expect(parseAttachmentMessage(replacedUiRow!.body)?.fileId).toBe(syncFid25);
    expect(ack25Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9505);
    disp25Spy.mockRestore();
    ack25Spy.mockRestore();

    // 9s-iv (Important I2): rollbackIncompleteImport failure recovery
    //   (A) attachmentDelete fails after fileTransferDelete succeeds -> MUST restore resumable checkpoint (NOT pending deletion) & keep parent!
    const makeIncompletePf1 = async (fid: string, name: string, fillByte: number) => {
      const k = generateFileKey();
      const plain = new Uint8Array(2048).fill(fillByte);
      const sha = sha256BytesHex(plain);
      const sid = deriveLocalStorageId(peer25Fpr, fid, { conversationKey: `c:${con25.id}`, manifestSha256: sha });
      const man = {
        kind: "pigeon-file-manifest" as const,
        v: 1 as const,
        fileId: fid,
        name,
        mime: "application/octet-stream",
        size: plain.byteLength,
        chunkSize: 1024,
        totalChunks: 2,
        sha256: sha,
        fileKeyB64: b64(k),
      };
      const mid = randomMsgId();
      const ct = await pgp.encryptAndSignWithKey(JSON.stringify(man), store.identity!.publicKey, peer25.privateKey, pass);
      const blocks = splitMessage(ct, { msgId: mid }).map((b) => b.text);
      const c0 = encryptFileChunk({ fileKey: k, fileId: fid, idx: 0, totalChunks: 2, fileSha256: sha, plaintext: plain.slice(0, 1024) });
      const pf1 = formatOfflineStreamHeader(blocks) + formatOfflineStreamChunk({ idx: 0, nonceB64: c0.nonceB64, ctB64: c0.ctB64 });
      return { sid, mid, pf1 };
    };

    const caseD = await makeIncompletePf1("25252525252525252525252525250005", "r25-attdel-fail.bin", 0x55);
    // Round-26 Important (I2): Simulate non-atomic native attachmentDelete that deletes chunk 0 before failing!
    // Rollback MUST conservatively reset receivedIndices to [] so a subsequent resume rewrites chunk 0 instead of skipping it!
    const failAttDel25 = vi.spyOn(tauri, "attachmentDelete").mockImplementationOnce(async (sid) => {
      mock.db.attChunks.delete(`${sid}:0`);
      throw new Error("partial disk busy on attachmentDelete");
    });
    let errD: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(caseD.pf1, con25.id);
      } catch (e) {
        errD = e;
      }
    });
    failAttDel25.mockRestore();
    expect(String(errD)).toMatch(/不完整/);
    expect(mock.db.messages.some((m) => m.msgId === caseD.mid)).toBe(true);
    expect(mock.db.fileTransfers.has(caseD.sid)).toBe(true);
    expect(mock.db.attChunks.has(`${caseD.sid}:0`)).toBe(false);
    const restoredRecD = mock.db.fileTransfers.get(caseD.sid)!;
    const restoredDataD = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, restoredRecD.payload, "file-transfer", { allowLegacyPlaintext: true }),
    ) as { receivedIndices: number[] };
    expect(restoredDataD.receivedIndices).toEqual([]);

    //   (B) messageDelete fails after fileTransferDelete + attachmentDelete succeed ->
    //       MUST restore clean empty resumable checkpoint (receivedIndices: []) & keep parent consistent!
    const caseE = await makeIncompletePf1("25252525252525252525252525250006", "r25-msgdel-fail.bin", 0x66);
    const failMsgDel25 = vi.spyOn(tauri, "messageDelete").mockRejectedValueOnce(new Error("sqlite busy on messageDelete"));
    let errE: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(caseE.pf1, con25.id);
      } catch (e) {
        errE = e;
      }
    });
    failMsgDel25.mockRestore();
    expect(String(errE)).toMatch(/不完整/);
    expect(mock.db.messages.some((m) => m.msgId === caseE.mid)).toBe(true);
    expect(mock.db.attChunks.has(`${caseE.sid}:0`)).toBe(false);
    expect(mock.db.fileTransfers.has(caseE.sid)).toBe(true);
    const restoredRecE = mock.db.fileTransfers.get(caseE.sid)!;
    const restoredDataE = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, restoredRecE.payload, "file-transfer", { allowLegacyPlaintext: true }),
    ) as { receivedIndices: number[] };
    expect(restoredDataE.receivedIndices).toEqual([]);
  }, 60000);

  it("Round-26 regressions (Critical 1..2 + Important I2 + completedFile offline import): legacy slot isolation by conv+manifest, persist-before-mutate msgId rebind, outer messageExists=true rollback race re-checks inside lock, dirty checkpoint retry on redelivery, and completed-on-header offline import succeeds cleanly", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round26-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR26", email: "owner26@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const peer26 = await pgp.generateIdentity({ name: "PeerR26", email: "peer26@example.org", passphrase: pass });
    const peer26Fpr = normalizeFpr(peer26.fingerprint);
    let con26!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con26 = await store.addContactFromKey(peer26.publicKey, "PeerR26");
    });
    const dmRoomId26 = `relay-dm:${[myFpr, peer26Fpr].sort().join(":")}`;

    const connectRelay26 = async (token: string) => {
      act(() => store.connectRelay("wss://relay-r26.example"));
      const ws = FakeRelaySocket.last!;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: "RelayR26",
          nonce: `nr26_${token}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        ws.emit({
          type: "auth_ok",
          token,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          device_sync_enabled: true,
          device_count: 2,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };

    const sealDmFrame26 = async (payload: object, mid: string) => {
      const ct = await pgp.encryptAndSignWithKey(
        pgp.encodePgpContext({
          text: JSON.stringify(payload),
          from: peer26Fpr,
          roomId: dmRoomId26,
          msgId: mid,
          recipients: [myFpr],
          ts: Date.now(),
        }),
        store.identity!.publicKey,
        peer26.privateKey,
        pass,
      );
      return splitMessage(ct, { msgId: mid }).map((b) => b.text);
    };

    // 9t-i (Critical 1A): Active legacy slot for File A (sender + sharedFid, shaA) MUST NOT be hijacked as an orphan slot
    // by a new manifest for File B with the SAME (sender + sharedFid) but DIFFERENT shaB!
    const sharedFid26 = "26262626262626262626262626260001";
    const keyA26 = generateFileKey();
    const plainA26 = new Uint8Array(2048).fill(0x1a);
    const shaA26 = sha256BytesHex(plainA26);
    const legacySidA26 = deriveLocalStorageId(peer26Fpr, sharedFid26);
    const manA26 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: sharedFid26,
      name: "r26-legacy-a.bin",
      mime: "application/octet-stream",
      size: plainA26.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaA26,
      fileKeyB64: b64(keyA26),
    };
    const msgIdA26 = randomMsgId();
    const encBodyA26 = await pqSession.encryptLocalStringWithSession(
      null,
      encodeAttachmentMessage({
        fileId: sharedFid26,
        storageId: legacySidA26,
        name: manA26.name,
        mime: manA26.mime,
        size: manA26.size,
        sha256: shaA26,
        totalChunks: 2,
      }),
      "msg",
    );
    const rowIdA26 = Math.max(310_000, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: rowIdA26,
      contactId: con26.id,
      groupId: null,
      direction: "in",
      body: encBodyA26,
      msgId: msgIdA26,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer26Fpr,
      channel: "relay",
      createdAt: Date.now() - 5000,
    });
    await tauri.fileTransferUpsert({
      storageId: legacySidA26,
      fileId: sharedFid26,
      senderFpr: peer26Fpr,
      direction: "in",
      contactId: con26.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manA26,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: rowIdA26,
          msgKey: String(con26.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });

    // Also set up 9t-ii (Critical 1B): Existing DB parent row + msgId=0 checkpoint for File Rebind
    const fidRebind = "26262626262626262626262626260002";
    const keyRebind = generateFileKey();
    const plainRebind = new Uint8Array(2048).fill(0x2b);
    const shaRebind = sha256BytesHex(plainRebind);
    const sidRebind = deriveLocalStorageId(peer26Fpr, fidRebind, {
      conversationKey: `c:${con26.id}`,
      manifestSha256: shaRebind,
    });
    const manRebind = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidRebind,
      name: "r26-rebind.bin",
      mime: "application/octet-stream",
      size: plainRebind.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaRebind,
      fileKeyB64: b64(keyRebind),
    };
    const msgIdRebind = randomMsgId();
    const encBodyRebind = await pqSession.encryptLocalStringWithSession(
      null,
      encodeAttachmentMessage({
        fileId: fidRebind,
        storageId: sidRebind,
        name: manRebind.name,
        mime: manRebind.mime,
        size: manRebind.size,
        sha256: shaRebind,
        totalChunks: 2,
      }),
      "msg",
    );
    const rowIdRebind = rowIdA26 + 1;
    mock.db.messages.push({
      id: rowIdRebind,
      contactId: con26.id,
      groupId: null,
      direction: "in",
      body: encBodyRebind,
      msgId: msgIdRebind,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer26Fpr,
      channel: "relay",
      createdAt: Date.now() - 4000,
    });
    await tauri.fileTransferUpsert({
      storageId: sidRebind,
      fileId: fidRebind,
      senderFpr: peer26Fpr,
      direction: "in",
      contactId: con26.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manRebind,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(con26.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });

    // Also set up 9t-v: Unlocked msgId=0 transfer with chunk 0 on disk + pending-ooo chunk 1 (no DB parent)
    const fidOffDone = "26262626262626262626262626260005";
    const keyOffDone = generateFileKey();
    const plainOffDone = new Uint8Array(2048);
    plainOffDone.fill(0x5a, 0, 1024);
    plainOffDone.fill(0x5b, 1024, 2048);
    const shaOffDone = sha256BytesHex(plainOffDone);
    const sidOffDone = deriveLocalStorageId(peer26Fpr, fidOffDone, {
      conversationKey: `c:${con26.id}`,
      manifestSha256: shaOffDone,
    });
    const oooKeyOffDone = deriveLocalStorageId(peer26Fpr, fidOffDone, { conversationKey: `c:${con26.id}` });
    const manOffDone = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidOffDone,
      name: "r26-off-completed.bin",
      mime: "application/octet-stream",
      size: plainOffDone.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaOffDone,
      fileKeyB64: b64(keyOffDone),
    };
    const encDiskOff0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidOffDone, 0, plainOffDone.slice(0, 1024), 2);
    await tauri.attachmentPutChunk(sidOffDone, 0, b64(encDiskOff0));
    const chunkOff1 = encryptFileChunk({
      fileKey: keyOffDone,
      fileId: fidOffDone,
      idx: 1,
      totalChunks: 2,
      fileSha256: shaOffDone,
      plaintext: plainOffDone.slice(1024, 2048),
    });
    await tauri.fileTransferUpsert({
      storageId: sidOffDone,
      fileId: fidOffDone,
      senderFpr: peer26Fpr,
      direction: "in",
      contactId: con26.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manOffDone,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(con26.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    await tauri.fileTransferUpsert({
      storageId: `ooo_${oooKeyOffDone}:1:r26tag`,
      fileId: fidOffDone,
      senderFpr: peer26Fpr,
      direction: "in",
      contactId: con26.id,
      groupId: null,
      status: "pending-ooo",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          oooKey: oooKeyOffDone,
          chunk: {
            kind: "pigeon-file-chunk",
            v: 1,
            fileId: fidOffDone,
            idx: 1,
            totalChunks: 2,
            nonceB64: chunkOff1.nonceB64,
            ctB64: chunkOff1.ctB64,
          },
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });

    // Lock & unlock to load legacySidA26, sidRebind (msgId=0), and sidOffDone (msgId=0) into incomingFilesRef!
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    const ws26 = await connectRelay26("tok_r26_a");
    const ack26Spy = vi.spyOn(RelayClient.prototype, "ack");

    // Verify 9t-i: Deliver File B (same sharedFid26, DIFFERENT shaB26!) -> MUST NOT hijack legacySidA26!
    const keyB26 = generateFileKey();
    const plainB26 = new Uint8Array(2048).fill(0x9f);
    const shaB26 = sha256BytesHex(plainB26);
    const modernSidB26 = deriveLocalStorageId(peer26Fpr, sharedFid26, {
      conversationKey: `c:${con26.id}`,
      manifestSha256: shaB26,
    });
    expect(modernSidB26).not.toBe(legacySidA26);
    const manB26 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: sharedFid26,
      name: "r26-modern-b.bin",
      mime: "application/octet-stream",
      size: plainB26.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaB26,
      fileKeyB64: b64(keyB26),
    };
    const msgIdB26 = randomMsgId();
    const blocksB26 = await sealDmFrame26(manB26, msgIdB26);
    act(() => {
      ws26.emit({ type: "message", from: peer26Fpr, msg_id: msgIdB26, blocks: blocksB26, queue_id: 9600, queued_at: Date.now() });
    });
    await waitFor(() =>
      expect(ack26Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9600),
    );
    expect(mock.db.fileTransfers.has(modernSidB26)).toBe(true);
    expect(mock.db.fileTransfers.has(legacySidA26)).toBe(true);
    const legacyAfterB = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(legacySidA26)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { manifest: { sha256: string }; receivedIndices: number[]; msgId: number };
    expect(legacyAfterB.manifest.sha256).toBe(shaA26);
    expect(legacyAfterB.receivedIndices).toEqual([0]);
    expect(legacyAfterB.msgId).toBe(rowIdA26);

    // Verify 9t-ii (Critical 1B): First rebind persistIncomingTransfer fails -> MUST NOT mutate msgId in memory;
    // second redelivery MUST still persist msgId=rowIdRebind before ACKing 9602!
    const blocksRebind = await sealDmFrame26(manRebind, msgIdRebind);
    const origFtUpsert26 = tauri.fileTransferUpsert;
    let rebindUpsertAttempts = 0;
    const rebindSpy26 = vi.spyOn(tauri, "fileTransferUpsert").mockImplementation(async (rec, ep, tok) => {
      if (rec.storageId === sidRebind) {
        rebindUpsertAttempts += 1;
        if (rebindUpsertAttempts === 1) {
          throw new Error("transient sqlite busy on rebind");
        }
      }
      return origFtUpsert26(rec, ep, tok);
    });
    act(() => {
      ws26.emit({ type: "message", from: peer26Fpr, msg_id: msgIdRebind, blocks: blocksRebind, queue_id: 9601, queued_at: Date.now() });
    });
    await waitFor(() => expect(rebindUpsertAttempts).toBe(1));
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(ack26Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).not.toContain(9601);
    act(() => {
      ws26.emit({ type: "message", from: peer26Fpr, msg_id: msgIdRebind, blocks: blocksRebind, queue_id: 9602, queued_at: Date.now() });
    });
    await waitFor(() =>
      expect(ack26Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9602),
    );
    rebindSpy26.mockRestore();
    expect(rebindUpsertAttempts).toBe(2);
    const persistedRebind = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(sidRebind)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { msgId: number };
    expect(persistedRebind.msgId).toBe(rowIdRebind);

    // Verify 9t-iv (Important I2): Dirty checkpoint when restoreResumableCheckpointLocked fails persistIncomingTransfer ->
    // redeliver via receivePaste (NO relay URL change! msgId & msgKey already match!) so needsJournalPersist === true
    // is the SOLE trigger forcing file_transfers rewrite before reporting success!
    const fidDirty26 = "26262626262626262626262626260004";
    const keyDirty26 = generateFileKey();
    const plainDirty26 = new Uint8Array(2048).fill(0x4d);
    const shaDirty26 = sha256BytesHex(plainDirty26);
    const sidDirty26 = deriveLocalStorageId(peer26Fpr, fidDirty26, {
      conversationKey: `c:${con26.id}`,
      manifestSha256: shaDirty26,
    });
    const manDirty26 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDirty26,
      name: "r26-dirty-cp.bin",
      mime: "application/octet-stream",
      size: plainDirty26.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaDirty26,
      fileKeyB64: b64(keyDirty26),
    };
    const msgIdDirty26 = randomMsgId();
    const blocksDirty26 = await sealDmFrame26(manDirty26, msgIdDirty26);
    const chunkDirty0 = encryptFileChunk({
      fileKey: keyDirty26,
      fileId: fidDirty26,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaDirty26,
      plaintext: plainDirty26.slice(0, 1024),
    });
    const pf1Dirty26 =
      formatOfflineStreamHeader(blocksDirty26) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkDirty0.nonceB64, ctB64: chunkDirty0.ctB64 });

    let attDelFailedDirty = false;
    const failAttDelDirty = vi.spyOn(tauri, "attachmentDelete").mockImplementationOnce(async (sid) => {
      mock.db.attChunks.delete(`${sid}:0`);
      attDelFailedDirty = true;
      throw new Error("partial delete err dirty");
    });
    let failRestoreUpsertOnce = true;
    const failRestoreUpsertSpy = vi.spyOn(tauri, "fileTransferUpsert").mockImplementation(async (rec, ep, tok) => {
      if (rec.storageId === sidDirty26 && attDelFailedDirty && failRestoreUpsertOnce) {
        failRestoreUpsertOnce = false;
        throw new Error("sqlite busy during restore checkpoint");
      }
      return origFtUpsert26(rec, ep, tok);
    });
    let dirtyImpErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(pf1Dirty26, con26.id);
      } catch (e) {
        dirtyImpErr = e;
      }
    });
    failAttDelDirty.mockRestore();
    failRestoreUpsertSpy.mockRestore();
    expect(String(dirtyImpErr)).toMatch(/不完整/);
    expect(mock.db.messages.some((m) => m.msgId === msgIdDirty26)).toBe(true);
    expect(mock.db.fileTransfers.has(sidDirty26)).toBe(false);
    // Redeliver manifest WITHOUT relay/sourceRelayUrl (so needsJournalPersist is the SOLE patch trigger!) ->
    // MUST rewrite file_transfers row!
    const dirtyRedelRep = await act(async () => store.receivePaste(blocksDirty26.join("\n\n"), con26.id));
    expect(dirtyRedelRep.errors).toHaveLength(0);
    expect(dirtyRedelRep.duplicates).toBe(1);
    expect(mock.db.fileTransfers.has(sidDirty26)).toBe(true);
    ack26Spy.mockRestore();

    // Verify 9t-v: Offline import of sidOffDone (msgId=0 with chunk 0 + OOO chunk 1) completes during onHeader ->
    // MUST return completedFile & succeed cleanly WITHOUT throwing "未能初始化离线文件的接收状态"!
    const msgIdOffDone = randomMsgId();
    const blocksOffDone = await sealDmFrame26(manOffDone, msgIdOffDone);
    const chunkOff0 = encryptFileChunk({
      fileKey: keyOffDone,
      fileId: fidOffDone,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaOffDone,
      plaintext: plainOffDone.slice(0, 1024),
    });
    const pf1OffDone =
      formatOfflineStreamHeader(blocksOffDone) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkOff0.nonceB64, ctB64: chunkOff0.ctB64 }) +
      formatOfflineStreamChunk({ idx: 1, nonceB64: chunkOff1.nonceB64, ctB64: chunkOff1.ctB64 });
    let offDoneErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(pf1OffDone, con26.id);
      } catch (e) {
        offDoneErr = e;
      }
    });
    expect(offDoneErr).toBeNull();
    expect(mock.db.messages.some((m) => m.msgId === msgIdOffDone)).toBe(true);
    expect(mock.db.attVerified.has(sidOffDone)).toBe(true);
    expect(mock.db.fileTransfers.has(sidOffDone)).toBe(false);
  }, 60000);

  it("Round-27 isolated regressions (9t-iii isolated + Critical 1A legacy conflict & cross-conv chunk + Critical 2 dual-lock + Important multi-message offline header)", async () => {
    vi.stubGlobal(
      "WebSocket",
      class extends FakeRelaySocket {
        constructor(url: string) {
          super(url);
          queueMicrotask(() => this.onopen?.());
        }
      },
    );
    let store!: ReturnType<typeof useStore>;
    function Harness() {
      store = useStore();
      return null;
    }
    render(
      <StoreProvider>
        <Harness />
      </StoreProvider>,
    );
    await waitFor(() => expect(store.ready).toBe(true));
    const pass = "Round27-Strong-Pass!2026";
    await act(async () => {
      await store.createIdentity({ name: "OwnerR27", email: "owner27@example.org", passphrase: pass, curve: "curve25519" });
      await store.setSetting("useRelayBlobBypass", false);
    });
    const myFpr = normalizeFpr(store.identity!.fingerprint);
    const peer27 = await pgp.generateIdentity({ name: "PeerR27", email: "peer27@example.org", passphrase: pass });
    const peer27Fpr = normalizeFpr(peer27.fingerprint);
    let con27!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      con27 = await store.addContactFromKey(peer27.publicKey, "PeerR27");
    });
    const dmRoomId27 = `relay-dm:${[myFpr, peer27Fpr].sort().join(":")}`;

    act(() => store.connectRelay("wss://relay-r27.example"));
    const ws27 = FakeRelaySocket.last!;
    await act(async () => {
      ws27.emit({
        type: "hello",
        server_name: "RelayR27",
        nonce: "nr27_a",
        blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
      });
      await waitFor(() =>
        expect(ws27.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
      );
      ws27.emit({
        type: "auth_ok",
        token: "tok_r27_a",
        queued: 0,
        blob_bypass_enabled: true,
        blob_max_bytes: 64 * 1024 * 1024,
        device_sync_enabled: true,
        device_count: 2,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));
    const ack27Spy = vi.spyOn(RelayClient.prototype, "ack");

    const sealDmFrame27 = async (payload: object, mid: string) => {
      const ct = await pgp.encryptAndSignWithKey(
        pgp.encodePgpContext({
          text: JSON.stringify(payload),
          from: peer27Fpr,
          roomId: dmRoomId27,
          msgId: mid,
          recipients: [myFpr],
          ts: Date.now(),
        }),
        store.identity!.publicKey,
        peer27.privateKey,
        pass,
      );
      return splitMessage(ct, { msgId: mid }).map((b) => b.text);
    };

    // 9t-iii (ISOLATED! ZERO other active incomingFilesRef, ZERO OOO, ZERO fileTransfers!):
    // Outer messageExists=true races with offline rollback deleting DB+UI parent ->
    // ONLY !hasVerifiedPlainTextParentInUi keeps it from short-circuiting to report.duplicates++!
    expect(mock.db.fileTransfers.size).toBe(0);
    const fidRace27 = "27272727272727272727272727270001";
    const keyRace27 = generateFileKey();
    const plainRace27 = new Uint8Array(2048).fill(0x3d);
    const shaRace27 = sha256BytesHex(plainRace27);
    const sidRace27 = deriveLocalStorageId(peer27Fpr, fidRace27, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaRace27,
    });
    const manRace27 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidRace27,
      name: "r27-isolated-race.bin",
      mime: "application/octet-stream",
      size: plainRace27.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaRace27,
      fileKeyB64: b64(keyRace27),
    };
    const msgIdRace27 = randomMsgId();
    const blocksRace27 = await sealDmFrame27(manRace27, msgIdRace27);
    const chunkRace0 = encryptFileChunk({
      fileKey: keyRace27,
      fileId: fidRace27,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaRace27,
      plaintext: plainRace27.slice(0, 1024),
    });
    const pf1Race27 =
      formatOfflineStreamHeader(blocksRace27) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkRace0.nonceB64, ctB64: chunkRace0.ctB64 });

    const origMsgDel27 = tauri.messageDelete;
    const origMsgExists27 = tauri.messageExists;
    let releaseRollbackMsgDel27!: () => void;
    let rollbackMsgDelPaused27 = false;
    let releaseOuterExists27!: () => void;
    let outerExistsPaused27 = false;
    const pauseMsgDel27 = vi.spyOn(tauri, "messageDelete").mockImplementation(async (id, ep, tok) => {
      const row = mock.db.messages.find((m) => m.id === id);
      if (row?.msgId === msgIdRace27 && !rollbackMsgDelPaused27) {
        rollbackMsgDelPaused27 = true;
        await new Promise<void>((resolve) => {
          releaseRollbackMsgDel27 = resolve;
        });
      }
      return origMsgDel27(id, ep, tok);
    });
    const pauseOuterExists27 = vi.spyOn(tauri, "messageExists").mockImplementation(async (mid, sfpr, gid) => {
      const r = await origMsgExists27(mid, sfpr, gid);
      if (mid === msgIdRace27 && rollbackMsgDelPaused27 && r === true && !outerExistsPaused27) {
        outerExistsPaused27 = true;
        await new Promise<void>((resolve) => {
          releaseOuterExists27 = resolve;
        });
      }
      return r;
    });
    const raceImpPromise27 = store.importOfflineEncryptedFile(pf1Race27, con27.id).catch((e) => e);
    await waitFor(() => expect(rollbackMsgDelPaused27).toBe(true));
    expect(mock.db.fileTransfers.size).toBe(0);
    act(() => {
      ws27.emit({ type: "message", from: peer27Fpr, msg_id: msgIdRace27, blocks: blocksRace27, queue_id: 9701, queued_at: Date.now() });
    });
    await waitFor(() => expect(outerExistsPaused27).toBe(true));
    releaseRollbackMsgDel27();
    const raceImpErr27 = await act(async () => raceImpPromise27);
    expect(String(raceImpErr27)).toMatch(/不完整/);
    expect(mock.db.messages.some((m) => m.msgId === msgIdRace27)).toBe(false);
    expect((store.messages[String(con27.id)] ?? []).some((m) => m.msgId === msgIdRace27)).toBe(false);
    expect(mock.db.fileTransfers.size).toBe(0);
    releaseOuterExists27();
    await waitFor(() =>
      expect(ack27Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9701),
    );
    pauseMsgDel27.mockRestore();
    pauseOuterExists27.mockRestore();
    expect(mock.db.messages.some((m) => m.msgId === msgIdRace27)).toBe(true);
    expect((store.messages[String(con27.id)] ?? []).some((m) => m.msgId === msgIdRace27)).toBe(true);
    expect(mock.db.fileTransfers.has(sidRace27)).toBe(true);

    // 9u-i (Critical 1A): Same parent row + same (sender, conv, fileId, sha256, size, totalChunks) at legacySid
    // with KEY_1 in file_transfers -> redelivered manifest with DIFFERENT fileKeyB64 = KEY_2 MUST reject legacy fallback
    // (NO overwrite of KEY_1 checkpoint & NO ACK)!
    const fidConf27 = "27272727272727272727272727270002";
    const keyConf1 = generateFileKey();
    const keyConf2 = generateFileKey();
    const plainConf = new Uint8Array(2048).fill(0x71);
    const shaConf = sha256BytesHex(plainConf);
    const legacySidConf = deriveLocalStorageId(peer27Fpr, fidConf27);
    const manConf1 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidConf27,
      name: "r27-legacy-key1.bin",
      mime: "application/octet-stream",
      size: plainConf.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaConf,
      fileKeyB64: b64(keyConf1),
    };
    const manConf2 = { ...manConf1, fileKeyB64: b64(keyConf2) };
    const msgIdConf = randomMsgId();
    const encBodyConf = await pqSession.encryptLocalStringWithSession(
      null,
      encodeAttachmentMessage({
        fileId: fidConf27,
        storageId: legacySidConf,
        name: manConf1.name,
        mime: manConf1.mime,
        size: manConf1.size,
        sha256: shaConf,
        totalChunks: 2,
      }),
      "msg",
    );
    const rowIdConf = Math.max(320_000, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: rowIdConf,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: encBodyConf,
      msgId: msgIdConf,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 2000,
    });
    // Persist legacy checkpoint with KEY_1 & receivedIndices=[0] in DB (NOT in incomingFilesRef so restoreExistingInLock runs!)
    await tauri.fileTransferUpsert({
      storageId: legacySidConf,
      fileId: fidConf27,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: con27.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manConf1,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: rowIdConf,
          msgKey: String(con27.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const blocksConf2 = await sealDmFrame27(manConf2, msgIdConf);
    const confRep = await act(async () => store.receivePaste(blocksConf2.join("\n\n"), con27.id));
    expect(confRep.errors.length).toBeGreaterThan(0);
    expect(confRep.errors[0]).toMatch(/冲突/);
    // KEY_1 checkpoint & receivedIndices=[0] MUST remain completely untouched!
    const afterConfRec = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(legacySidConf)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { manifest: { fileKeyB64: string }; receivedIndices: number[] };
    expect(afterConfRec.manifest.fileKeyB64).toBe(b64(keyConf1));
    expect(afterConfRec.receivedIndices).toEqual([0]);

    // 9u-i (B) Cross-conversation legacy chunk isolation:
    // Seed an active legacy slot in Group 1 (`grp_r27_1`), then send a matching-key chunk in DM ->
    // DM chunk MUST NOT be delivered into Group 1's active legacy slot!
    const grpId27 = "grp_r27_1";
    mock.db.groups.push({
      id: grpId27,
      name: "R27 Group",
      creator: myFpr,
      members: [myFpr, peer27Fpr],
      membershipUnverified: false,
      createdAt: Date.now(),
    });
    const fidXconv = "27272727272727272727272727270003";
    const keyXconv = generateFileKey();
    const plainXconv = new Uint8Array(2048).fill(0x82);
    const shaXconv = sha256BytesHex(plainXconv);
    const legacySidXconv = deriveLocalStorageId(peer27Fpr, fidXconv);
    const manXconv = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidXconv,
      name: "r27-grp-legacy.bin",
      mime: "application/octet-stream",
      size: plainXconv.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaXconv,
      fileKeyB64: b64(keyXconv),
    };
    const rowIdXconv = rowIdConf + 1;
    mock.db.messages.push({
      id: rowIdXconv,
      contactId: null,
      groupId: grpId27,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidXconv,
          storageId: legacySidXconv,
          name: manXconv.name,
          mime: manXconv.mime,
          size: manXconv.size,
          sha256: shaXconv,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: randomMsgId(),
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now(),
    });
    await tauri.fileTransferUpsert({
      storageId: legacySidXconv,
      fileId: fidXconv,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: null,
      groupId: grpId27,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manXconv,
          receivedIndices: [],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: rowIdXconv,
          msgKey: grpId27,
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const chunkXconv0 = encryptFileChunk({
      fileKey: keyXconv,
      fileId: fidXconv,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaXconv,
      plaintext: plainXconv.slice(0, 1024),
    });
    const dmChunkBlocks = await sealDmFrame27(
      {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: fidXconv,
        idx: 0,
        totalChunks: 2,
        nonceB64: chunkXconv0.nonceB64,
        ctB64: chunkXconv0.ctB64,
      },
      randomMsgId(),
    );
    const dmChunkRep = await act(async () => store.receivePaste(dmChunkBlocks.join("\n\n"), con27.id));
    expect(dmChunkRep.errors).toHaveLength(0);
    // Group 1's active legacy slot MUST NOT have received DM's chunk 0 (chunk 0 goes to DM OOO instead)!
    expect(mock.db.attChunks.has(`${legacySidXconv}:0`)).toBe(false);

    // 9u-ii-dual-lock (Critical 2 + Round-28 Minor):
    // Seed an unlocked msgId=0 legacy transfer (receivedIndices=[], NO DB parent) so offline incomplete import adopts legacySid
    // and runs rollbackIncompleteImport(legacySid) -> detaches legacySid from incomingFilesRef & deletes file_transfers,
    // then pauses inside messageDelete while STILL holding withFileSlotLock(legacySid)!
    // Under old single-lock code, a redelivered manifest saw legacySid detached, locked modernSid, and ran CONCURRENTLY;
    // under dual-lock withFileSlotLocks([modernSid, legacySid]), it MUST block until rollback finishes & releases legacySid!
    const fidDual28 = "28282828282828282828282828280001";
    const keyDual28 = generateFileKey();
    const plainDual28 = new Uint8Array(2048).fill(0x88);
    const shaDual28 = sha256BytesHex(plainDual28);
    const legacySidDual28 = deriveLocalStorageId(peer27Fpr, fidDual28);
    const modernSidDual28 = deriveLocalStorageId(peer27Fpr, fidDual28, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaDual28,
    });
    expect(modernSidDual28).not.toBe(legacySidDual28);
    const manDual28 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDual28,
      name: "r28-dual-lock.bin",
      mime: "application/octet-stream",
      size: plainDual28.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaDual28,
      fileKeyB64: b64(keyDual28),
    };
    const msgIdDual28 = randomMsgId();
    const blocksDual28 = await sealDmFrame27(manDual28, msgIdDual28);
    const chunkDual28_0 = encryptFileChunk({
      fileKey: keyDual28,
      fileId: fidDual28,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaDual28,
      plaintext: plainDual28.slice(0, 1024),
    });
    const pf1Dual28 =
      formatOfflineStreamHeader(blocksDual28) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkDual28_0.nonceB64, ctB64: chunkDual28_0.ctB64 });

    await tauri.fileTransferUpsert({
      storageId: legacySidDual28,
      fileId: fidDual28,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: con27.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manDual28,
          receivedIndices: [],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(con27.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));

    act(() => store.connectRelay("wss://relay-r28-dual.example"));
    const ws28d = FakeRelaySocket.last!;
    await act(async () => {
      ws28d.emit({
        type: "hello",
        server_name: "RelayR28D",
        nonce: "nr28_d",
        blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
      });
      await waitFor(() =>
        expect(ws28d.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
      );
      ws28d.emit({
        type: "auth_ok",
        token: "tok_r28_d",
        queued: 0,
        blob_bypass_enabled: true,
        blob_max_bytes: 64 * 1024 * 1024,
        device_sync_enabled: true,
        device_count: 2,
      });
    });
    await waitFor(() => expect(store.relayStatus).toBe("online"));

    const origAttInfo28 = tauri.attachmentInfo;
    let releaseLegacyRollbackDel!: () => void;
    let legacyRollbackDelPaused = false;
    let manifestEnteredLockWhileDetached = false;
    const pauseLegacyRollbackSpy = vi.spyOn(tauri, "messageDelete").mockImplementation(async (id, ep, tok) => {
      const row = mock.db.messages.find((m) => m.id === id);
      if (row?.msgId === msgIdDual28 && !legacyRollbackDelPaused) {
        legacyRollbackDelPaused = true;
        await new Promise<void>((resolve) => {
          releaseLegacyRollbackDel = resolve;
        });
      }
      return origMsgDel27(id, ep, tok);
    });
    const dualImpPromise = store.importOfflineEncryptedFile(pf1Dual28, con27.id).catch((e) => e);
    await waitFor(() => expect(legacyRollbackDelPaused).toBe(true));
    // At this exact point: legacySidDual28 IS DETACHED from incomingFilesRef & deleted from fileTransfers,
    // while rollbackIncompleteImport STILL holds withFileSlotLock(legacySidDual28) and DB parent row still exists!
    expect(mock.db.fileTransfers.has(legacySidDual28)).toBe(false);
    expect(mock.db.messages.some((m) => m.msgId === msgIdDual28)).toBe(true);

    const checkEarlyLockSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      if ((sid === modernSidDual28 || sid === legacySidDual28) && legacyRollbackDelPaused) {
        manifestEnteredLockWhileDetached = true;
      }
      return origAttInfo28(sid);
    });
    const origDecFrom28 = pgp.decryptFrom;
    let dualManDecrypted = false;
    const dualManDecSpy = vi.spyOn(pgp, "decryptFrom").mockImplementation(async (bin, pub) => {
      const r = await origDecFrom28(bin, pub);
      if (legacyRollbackDelPaused) dualManDecrypted = true;
      return r;
    });
    act(() => {
      ws28d.emit({ type: "message", from: peer27Fpr, msg_id: msgIdDual28, blocks: blocksDual28, queue_id: 9703, queued_at: Date.now() });
    });
    await waitFor(() => expect(dualManDecrypted).toBe(true));
    await Promise.resolve();
    await Promise.resolve();
    // Dual lock MUST block the redelivered manifest even though legacySidDual28 is already detached!
    expect(manifestEnteredLockWhileDetached).toBe(false);
    legacyRollbackDelPaused = false;
    releaseLegacyRollbackDel();
    const dualImpErr = await act(async () => dualImpPromise);
    expect(String(dualImpErr)).toMatch(/不完整/);
    await waitFor(() =>
      expect(ack27Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []))).toContain(9703),
    );
    pauseLegacyRollbackSpy.mockRestore();
    checkEarlyLockSpy.mockRestore();
    dualManDecSpy.mockRestore();
    // After rollback deleted the old legacy parent, the redelivered manifest MUST have recreated a fresh parent & modern slot!
    expect(mock.db.messages.some((m) => m.msgId === msgIdDual28)).toBe(true);
    expect(mock.db.fileTransfers.has(modernSidDual28)).toBe(true);

    // 9v-i (Round-28 Critical 1A):
    //   (A) Coexisting legacy parent (legacySid, KEY_L) + active modern slot (modernSid, KEY_M) with SAME (sender, conv, fileId, sha256):
    //       redelivering legacy manifest (KEY_L) MUST NOT hijack/rebind modernSid onto the legacy parent!
    const fidCoex = "28282828282828282828282828280002";
    const keyCoexLegacy = generateFileKey();
    const keyCoexModern = generateFileKey();
    const plainCoex = new Uint8Array(2048).fill(0xaa);
    const shaCoex = sha256BytesHex(plainCoex);
    const legacySidCoex = deriveLocalStorageId(peer27Fpr, fidCoex);
    const modernSidCoex = deriveLocalStorageId(peer27Fpr, fidCoex, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaCoex,
    });
    const manCoexLegacy = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidCoex,
      name: "r28-coex.bin",
      mime: "application/octet-stream",
      size: plainCoex.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaCoex,
      fileKeyB64: b64(keyCoexLegacy),
    };
    const manCoexModern = { ...manCoexLegacy, fileKeyB64: b64(keyCoexModern) };
    const msgIdCoexLegacy = randomMsgId();
    const msgIdCoexModern = randomMsgId();
    const rowIdCoexLegacy = Math.max(330_000, ...mock.db.messages.map((m) => m.id)) + 1;
    const rowIdCoexModern = rowIdCoexLegacy + 1;
    mock.db.messages.push(
      {
        id: rowIdCoexLegacy,
        contactId: con27.id,
        groupId: null,
        direction: "in",
        body: await pqSession.encryptLocalStringWithSession(
          null,
          encodeAttachmentMessage({
            fileId: fidCoex,
            storageId: legacySidCoex,
            name: manCoexLegacy.name,
            mime: manCoexLegacy.mime,
            size: manCoexLegacy.size,
            sha256: shaCoex,
            totalChunks: 2,
          }),
          "msg",
        ),
        msgId: msgIdCoexLegacy,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: peer27Fpr,
        channel: "relay",
        createdAt: Date.now() - 3000,
      },
      {
        id: rowIdCoexModern,
        contactId: con27.id,
        groupId: null,
        direction: "in",
        body: await pqSession.encryptLocalStringWithSession(
          null,
          encodeAttachmentMessage({
            fileId: fidCoex,
            storageId: modernSidCoex,
            name: manCoexModern.name,
            mime: manCoexModern.mime,
            size: manCoexModern.size,
            sha256: shaCoex,
            totalChunks: 2,
          }),
          "msg",
        ),
        msgId: msgIdCoexModern,
        blocks: [],
        signatureOk: true,
        status: "local",
        senderFpr: peer27Fpr,
        channel: "relay",
        createdAt: Date.now() - 2000,
      },
    );
    // Load active modernSidCoex (KEY_M, receivedIndices=[0]) into incomingFilesRef via unlock (legacySidCoex has no checkpoint yet):
    await tauri.fileTransferUpsert({
      storageId: modernSidCoex,
      fileId: fidCoex,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: con27.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manCoexModern,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: rowIdCoexModern,
          msgKey: String(con27.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // Redeliver legacy manifest (msgIdCoexLegacy, KEY_L) -> MUST restore legacySidCoex and leave modernSidCoex (KEY_M, rowIdCoexModern, [0]) untouched!
    const blocksCoexLegacy = await sealDmFrame27(manCoexLegacy, msgIdCoexLegacy);
    const coexLegRep = await act(async () => store.receivePaste(blocksCoexLegacy.join("\n\n"), con27.id));
    expect(coexLegRep.errors).toHaveLength(0);
    expect(mock.db.fileTransfers.has(legacySidCoex)).toBe(true);
    const modernAfterCoex = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(modernSidCoex)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { manifest: { fileKeyB64: string }; receivedIndices: number[]; msgId: number };
    expect(modernAfterCoex.manifest.fileKeyB64).toBe(b64(keyCoexModern));
    expect(modernAfterCoex.receivedIndices).toEqual([0]);
    expect(modernAfterCoex.msgId).toBe(rowIdCoexModern);

    //   (B) Persisted modern checkpoint (KEY_1, [0], NOT in memory) + conflicting manifest for same modern parent with KEY_2 ->
    //       MUST REJECT without overwriting KEY_1's checkpoint!
    const fidModConf = "28282828282828282828282828280003";
    const keyMod1 = generateFileKey();
    const keyMod2 = generateFileKey();
    const plainModConf = new Uint8Array(2048).fill(0xbb);
    const shaModConf = sha256BytesHex(plainModConf);
    const sidModConf = deriveLocalStorageId(peer27Fpr, fidModConf, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaModConf,
    });
    const manMod1 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidModConf,
      name: "r28-mod-conf.bin",
      mime: "application/octet-stream",
      size: plainModConf.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaModConf,
      fileKeyB64: b64(keyMod1),
    };
    const manMod2 = { ...manMod1, fileKeyB64: b64(keyMod2) };
    const msgIdModConf = randomMsgId();
    const rowIdModConf = rowIdCoexModern + 1;
    mock.db.messages.push({
      id: rowIdModConf,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidModConf,
          storageId: sidModConf,
          name: manMod1.name,
          mime: manMod1.mime,
          size: manMod1.size,
          sha256: shaModConf,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: msgIdModConf,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    await tauri.fileTransferUpsert({
      storageId: sidModConf,
      fileId: fidModConf,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: con27.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manMod1,
          receivedIndices: [0],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: rowIdModConf,
          msgKey: String(con27.id),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    const blocksMod2 = await sealDmFrame27(manMod2, msgIdModConf);
    const modConfRep = await act(async () => store.receivePaste(blocksMod2.join("\n\n"), con27.id));
    expect(modConfRep.errors.length).toBeGreaterThan(0);
    expect(modConfRep.errors[0]).toMatch(/冲突/);
    const modAfterConf = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(sidModConf)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { manifest: { fileKeyB64: string }; receivedIndices: number[] };
    expect(modAfterConf.manifest.fileKeyB64).toBe(b64(keyMod1));
    expect(modAfterConf.receivedIndices).toEqual([0]);

    // 9v-ii (Round-28 Important): OOO post-upsert rescan MUST match DM contactId —
    // an active slot for another contactId with the same fingerprint MUST NOT absorb & delete con27's OOO chunk!
    const fidDmOoo = "28282828282828282828282828280004";
    const keyDmOoo = generateFileKey();
    const plainDmOoo = new Uint8Array(2048).fill(0xcc);
    const shaDmOoo = sha256BytesHex(plainDmOoo);
    const otherContactId = con27.id + 999;
    const otherSlotSid = deriveLocalStorageId(peer27Fpr, fidDmOoo);
    const manDmOoo = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDmOoo,
      name: "r28-dm-ooo.bin",
      mime: "application/octet-stream",
      size: plainDmOoo.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaDmOoo,
      fileKeyB64: b64(keyDmOoo),
    };
    await tauri.fileTransferUpsert({
      storageId: otherSlotSid,
      fileId: fidDmOoo,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: otherContactId,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: await pqSession.encryptLocalStringWithSession(
        null,
        JSON.stringify({
          manifest: manDmOoo,
          receivedIndices: [],
          consumedOooStorageIds: [],
          seenChunkKeys: [],
          msgId: 0,
          msgKey: String(otherContactId),
        }),
        "file-transfer",
      ),
      updatedAt: Date.now(),
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const chunkDmOoo0 = encryptFileChunk({
      fileKey: keyDmOoo,
      fileId: fidDmOoo,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaDmOoo,
      plaintext: plainDmOoo.slice(0, 1024),
    });
    const dmOooBlocks = await sealDmFrame27(
      {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: fidDmOoo,
        idx: 0,
        totalChunks: 2,
        nonceB64: chunkDmOoo0.nonceB64,
        ctB64: chunkDmOoo0.ctB64,
      },
      randomMsgId(),
    );
    const dmOooRep = await act(async () => store.receivePaste(dmOooBlocks.join("\n\n"), con27.id));
    expect(dmOooRep.errors).toHaveLength(0);
    // otherContactId's slot MUST NOT have absorbed con27's chunk, and con27's OOO row MUST remain persisted!
    expect(mock.db.attChunks.has(`${otherSlotSid}:0`)).toBe(false);
    const expectedDmOooKey = deriveLocalStorageId(peer27Fpr, fidDmOoo, { conversationKey: `c:${con27.id}` });
    expect([...mock.db.fileTransfers.keys()].some((k) => k.startsWith(`ooo_${expectedDmOooKey}:`))).toBe(true);

    // 9u-ii (Important 2): Multi-message offline header containing already-completed File A + brand-new File B
    // MUST be rejected BEFORE calling receivePasteInternal / inserting File B into DB!
    const fidMixA = "27272727272727272727272727270004";
    const keyMixA = generateFileKey();
    const plainMixA = new Uint8Array(1024).fill(0x91);
    const shaMixA = sha256BytesHex(plainMixA);
    const sidMixA = deriveLocalStorageId(peer27Fpr, fidMixA, { conversationKey: `c:${con27.id}`, manifestSha256: shaMixA });
    const manMixA = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidMixA,
      name: "r27-mix-a.bin",
      mime: "application/octet-stream",
      size: plainMixA.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaMixA,
      fileKeyB64: b64(keyMixA),
    };
    const encMixA0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidMixA, 0, plainMixA, 1);
    await tauri.attachmentPutChunk(sidMixA, 0, b64(encMixA0));
    await tauri.attachmentAssemble(sidMixA, 1);
    await tauri.attachmentMarkVerified(sidMixA, { format: "pga2", plainSize: plainMixA.byteLength, sha256: shaMixA, totalChunks: 1 });
    const msgIdMixA = randomMsgId();
    const blocksMixA = await sealDmFrame27(manMixA, msgIdMixA);

    const fidMixB = "27272727272727272727272727270005";
    const keyMixB = generateFileKey();
    const plainMixB = new Uint8Array(1024).fill(0x92);
    const shaMixB = sha256BytesHex(plainMixB);
    const sidMixB = deriveLocalStorageId(peer27Fpr, fidMixB, { conversationKey: `c:${con27.id}`, manifestSha256: shaMixB });
    const manMixB = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidMixB,
      name: "r27-mix-b.bin",
      mime: "application/octet-stream",
      size: plainMixB.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaMixB,
      fileKeyB64: b64(keyMixB),
    };
    const msgIdMixB = randomMsgId();
    const blocksMixB = await sealDmFrame27(manMixB, msgIdMixB);
    const chunkMixB0 = encryptFileChunk({
      fileKey: keyMixB,
      fileId: fidMixB,
      idx: 0,
      totalChunks: 1,
      fileSha256: shaMixB,
      plaintext: plainMixB,
    });
    const mixedHeaderPf1 =
      formatOfflineStreamHeader([...blocksMixA, ...blocksMixB]) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkMixB0.nonceB64, ctB64: chunkMixB0.ctB64 });

    let mixedErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(mixedHeaderPf1, con27.id);
      } catch (e) {
        mixedErr = e;
      }
    });
    expect(String(mixedErr)).toMatch(/单个文件/);
    expect(mock.db.messages.some((m) => m.msgId === msgIdMixB)).toBe(false);
    expect(mock.db.fileTransfers.has(sidMixB)).toBe(false);

    // 9w-i (Round-29 Critical 1A #1): Modern slot already completed on disk MUST NOT mark a legacy parent row completed,
    // bypass legacy-slot key conflict checks, or retire legacy OOO chunks!
    const fidDoneOther = "29292929292929292929292929290001";
    const keyDoneOtherLeg1 = generateFileKey();
    const keyDoneOtherLeg2 = generateFileKey();
    const plainDoneOther = new Uint8Array(2048).fill(0xd1);
    const shaDoneOther = sha256BytesHex(plainDoneOther);
    const legacySidDoneOther = deriveLocalStorageId(peer27Fpr, fidDoneOther);
    const modernSidDoneOther = deriveLocalStorageId(peer27Fpr, fidDoneOther, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaDoneOther,
    });
    const manDoneOther1 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDoneOther,
      name: "r29-other-slot-done.bin",
      mime: "application/octet-stream",
      size: plainDoneOther.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaDoneOther,
      fileKeyB64: b64(keyDoneOtherLeg1),
    };
    const manDoneOther2 = { ...manDoneOther1, fileKeyB64: b64(keyDoneOtherLeg2) };
    // Mark MODERN slot as already verified on disk, while LEGACY slot is missing/incomplete!
    const encModDone0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidDoneOther, 0, plainDoneOther.slice(0, 1024), 2);
    const encModDone1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidDoneOther, 1, plainDoneOther.slice(1024, 2048), 2);
    await tauri.attachmentPutChunk(modernSidDoneOther, 0, b64(encModDone0));
    await tauri.attachmentPutChunk(modernSidDoneOther, 1, b64(encModDone1));
    await tauri.attachmentAssemble(modernSidDoneOther, 2);
    await tauri.attachmentMarkVerified(modernSidDoneOther, { format: "pga2", plainSize: plainDoneOther.byteLength, sha256: shaDoneOther, totalChunks: 2 });
    const msgIdDoneOther = randomMsgId();
    const rowIdDoneOther = Math.max(340_000, ...mock.db.messages.map((m) => m.id)) + 1;
    mock.db.messages.push({
      id: rowIdDoneOther,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidDoneOther,
          storageId: legacySidDoneOther,
          name: manDoneOther1.name,
          mime: manDoneOther1.mime,
          size: manDoneOther1.size,
          sha256: shaDoneOther,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: msgIdDoneOther,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    // Buffer OOO chunk 0 for KEY_1 before manifest redelivery
    const chunkDoneOther0 = encryptFileChunk({
      fileKey: keyDoneOtherLeg1,
      fileId: fidDoneOther,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaDoneOther,
      plaintext: plainDoneOther.slice(0, 1024),
    });
    const oooDoneOtherBlocks = await sealDmFrame27(
      {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: fidDoneOther,
        idx: 0,
        totalChunks: 2,
        nonceB64: chunkDoneOther0.nonceB64,
        ctB64: chunkDoneOther0.ctB64,
      },
      randomMsgId(),
    );
    const oooDoneOtherRep = await act(async () => store.receivePaste(oooDoneOtherBlocks.join("\n\n"), con27.id));
    expect(oooDoneOtherRep.errors).toHaveLength(0);
    // Redeliver legacy manifest (KEY_1): MUST NOT return completedFile due to modernSidDoneOther; MUST restore legacySidDoneOther & drain chunk 0!
    const blocksDoneOther1 = await sealDmFrame27(manDoneOther1, msgIdDoneOther);
    const doneOtherRep1 = await act(async () => store.receivePaste(blocksDoneOther1.join("\n\n"), con27.id));
    expect(doneOtherRep1.errors).toHaveLength(0);
    expect(doneOtherRep1.completedFile).toBeFalsy();
    expect(mock.db.attVerified.has(legacySidDoneOther)).toBe(false);
    expect(mock.db.attChunks.has(`${legacySidDoneOther}:0`)).toBe(true);
    expect(mock.db.fileTransfers.has(legacySidDoneOther)).toBe(true);
    // Redelivering conflicting KEY_2 for the same legacy parent MUST STILL fail with conflict even though modernSidDoneOther is verified!
    const blocksDoneOther2 = await sealDmFrame27(manDoneOther2, msgIdDoneOther);
    const doneOtherRep2 = await act(async () => store.receivePaste(blocksDoneOther2.join("\n\n"), con27.id));
    expect(doneOtherRep2.errors.length).toBeGreaterThan(0);
    expect(doneOtherRep2.errors[0]).toMatch(/冲突/);

    // 9w-ii (Round-29 Critical 1A #2): msgId=0 checkpoint with chunk 0 + sourceRelayUrl fails decrypt during unlock (not in incomingFilesRef) ->
    // subsequent incomplete offline import MUST inherit persisted receivedIndices=[0], sourceRelayUrl, and hasExternalProgress=true,
    // preserving chunk 0, DB parent row, and checkpoint!
    const fidUnloaded = "29292929292929292929292929290002";
    const keyUnloaded = generateFileKey();
    const plainUnloaded = new Uint8Array(2048).fill(0xd2);
    const shaUnloaded = sha256BytesHex(plainUnloaded);
    const sidUnloaded = deriveLocalStorageId(peer27Fpr, fidUnloaded, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaUnloaded,
    });
    const manUnloaded = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidUnloaded,
      name: "r29-unloaded-msgid0.bin",
      mime: "application/octet-stream",
      size: plainUnloaded.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaUnloaded,
      fileKeyB64: b64(keyUnloaded),
    };
    const encDiskUnl0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidUnloaded, 0, plainUnloaded.slice(0, 1024), 2);
    await tauri.attachmentPutChunk(sidUnloaded, 0, b64(encDiskUnl0));
    const unloadedPayloadEnc = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify({
        manifest: manUnloaded,
        receivedIndices: [0],
        consumedOooStorageIds: [],
        seenChunkKeys: [],
        msgId: 0,
        msgKey: String(con27.id),
        sourceRelayUrl: "wss://orig-r29.example",
      }),
      "file-transfer",
    );
    await tauri.fileTransferUpsert({
      storageId: sidUnloaded,
      fileId: fidUnloaded,
      senderFpr: peer27Fpr,
      direction: "in",
      contactId: con27.id,
      groupId: null,
      status: "receiving",
      verified: false,
      payload: unloadedPayloadEnc,
      updatedAt: Date.now(),
    });
    // Fail decrypting unloadedPayloadEnc during unlock so prepareUnlockedWorkspace does NOT load sidUnloaded into incomingFilesRef!
    const origDecSingle29 = pqSession.decryptLocalStringWithSession;
    const failUnlockFt29 = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      if (stored === unloadedPayloadEnc && scope === "file-transfer") {
        throw new Error("transient file-transfer decrypt error at unlock");
      }
      return origDecSingle29(h, stored, scope, opts);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    failUnlockFt29.mockRestore();
    // Confirm sidUnloaded was NOT loaded into UI/incomingFilesRef at unlock:
    expect(store.fileTransfers[sidUnloaded]).toBeUndefined();

    // Now run incomplete offline import (manifest + chunk 0, missing chunk 1) ->
    // Branch 4 MUST inherit persisted receivedIndices=[0], sourceRelayUrl, and hasExternalProgress=true ->
    // rollback MUST preserve parent message, chunk 0, AND persisted checkpoint!
    const msgIdUnloaded = randomMsgId();
    const blocksUnloaded = await sealDmFrame27(manUnloaded, msgIdUnloaded);
    const chunkUnl0 = encryptFileChunk({
      fileKey: keyUnloaded,
      fileId: fidUnloaded,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaUnloaded,
      plaintext: plainUnloaded.slice(0, 1024),
    });
    const pf1Unloaded =
      formatOfflineStreamHeader(blocksUnloaded) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkUnl0.nonceB64, ctB64: chunkUnl0.ctB64 });
    let unlImpErr: unknown = null;
    await act(async () => {
      try {
        await store.importOfflineEncryptedFile(pf1Unloaded, con27.id);
      } catch (e) {
        unlImpErr = e;
      }
    });
    expect(String(unlImpErr)).toMatch(/不完整/);
    expect(mock.db.messages.some((m) => m.msgId === msgIdUnloaded)).toBe(true);
    expect(mock.db.attChunks.has(`${sidUnloaded}:0`)).toBe(true);
    expect(mock.db.fileTransfers.has(sidUnloaded)).toBe(true);
    const inheritedRecUnl = JSON.parse(
      await pqSession.decryptLocalStringWithSession(null, mock.db.fileTransfers.get(sidUnloaded)!.payload, "file-transfer", {
        allowLegacyPlaintext: true,
      }),
    ) as { receivedIndices: number[]; sourceRelayUrl?: string; msgId: number };
    expect(inheritedRecUnl.receivedIndices).toEqual([0]);
    expect(inheritedRecUnl.sourceRelayUrl).toBe("wss://orig-r29.example");
    expect(inheritedRecUnl.msgId).toBeGreaterThan(0);

    // 9x-i (Round-30 Critical): Ultra-legacy parent row WITHOUT storageId (MessageBubble reads att.storageId ?? att.fileId):
    // When modernSid is verified on disk while raw fileId slot is absent:
    //   (A) If persistent rebind (messageUpdateBody) fails -> MUST defer WITHOUT returning completedFile or retiring OOO!
    //   (B) Once messageUpdateBody succeeds -> DB & UI parent durably rebind to modernSid, THEN completedFile=true!
    const fidNoSid = "30303030303030303030303030300001";
    const keyNoSid = generateFileKey();
    const plainNoSid = new Uint8Array(2048).fill(0xe1);
    const shaNoSid = sha256BytesHex(plainNoSid);
    const modernSidNoSid = deriveLocalStorageId(peer27Fpr, fidNoSid, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaNoSid,
    });
    const manNoSid = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidNoSid,
      name: "r30-no-storageid.bin",
      mime: "application/octet-stream",
      size: plainNoSid.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaNoSid,
      fileKeyB64: b64(keyNoSid),
    };
    const encNoSidMod0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidNoSid, 0, plainNoSid.slice(0, 1024), 2);
    const encNoSidMod1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidNoSid, 1, plainNoSid.slice(1024, 2048), 2);
    await tauri.attachmentPutChunk(modernSidNoSid, 0, b64(encNoSidMod0));
    await tauri.attachmentPutChunk(modernSidNoSid, 1, b64(encNoSidMod1));
    await tauri.attachmentAssemble(modernSidNoSid, 2);
    await tauri.attachmentMarkVerified(modernSidNoSid, { format: "pga2", plainSize: plainNoSid.byteLength, sha256: shaNoSid, totalChunks: 2 });
    const msgIdNoSid = randomMsgId();
    const rowIdNoSid = Math.max(350_000, ...mock.db.messages.map((m) => m.id)) + 1;
    // Ultra-legacy descriptor explicitly OMITTING storageId!
    mock.db.messages.push({
      id: rowIdNoSid,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidNoSid,
          name: manNoSid.name,
          mime: manNoSid.mime,
          size: manNoSid.size,
          sha256: shaNoSid,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: msgIdNoSid,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    // Buffer OOO chunk 0 so we prove failed rebind does NOT retire it!
    const chunkNoSid0 = encryptFileChunk({
      fileKey: keyNoSid,
      fileId: fidNoSid,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaNoSid,
      plaintext: plainNoSid.slice(0, 1024),
    });
    const oooNoSidBlocks = await sealDmFrame27(
      {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: fidNoSid,
        idx: 0,
        totalChunks: 2,
        nonceB64: chunkNoSid0.nonceB64,
        ctB64: chunkNoSid0.ctB64,
      },
      randomMsgId(),
    );
    const oooNoSidRep = await act(async () => store.receivePaste(oooNoSidBlocks.join("\n\n"), con27.id));
    expect(oooNoSidRep.errors).toHaveLength(0);
    const oooNoSidKey = deriveLocalStorageId(peer27Fpr, fidNoSid, { conversationKey: `c:${con27.id}` });
    expect([...mock.db.fileTransfers.keys()].some((k) => k.startsWith(`ooo_${oooNoSidKey}:`))).toBe(true);

    const blocksNoSid = await sealDmFrame27(manNoSid, msgIdNoSid);
    // (A) Fail messageUpdateBody once -> MUST defer WITHOUT completedFile and WITHOUT retiring OOO!
    const failRebindBodySpy = vi.spyOn(tauri, "messageUpdateBody").mockRejectedValueOnce(new Error("sqlite busy on rebind body"));
    const noSidFailRep = await act(async () => store.receivePaste(blocksNoSid.join("\n\n"), con27.id));
    failRebindBodySpy.mockRestore();
    expect(noSidFailRep.errors.length).toBeGreaterThan(0);
    expect(noSidFailRep.completedFile).toBeFalsy();
    expect([...mock.db.fileTransfers.keys()].some((k) => k.startsWith(`ooo_${oooNoSidKey}:`))).toBe(true);

    // (B) Retry with messageUpdateBody working -> DB & UI parent durably rebind storageId -> modernSidNoSid, THEN completedFile=true!
    const noSidOkRep = await act(async () => store.receivePaste(blocksNoSid.join("\n\n"), con27.id));
    expect(noSidOkRep.errors).toHaveLength(0);
    expect(noSidOkRep.completedFile).toBe(true);
    const reboundUiNoSid = (store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdNoSid);
    expect(reboundUiNoSid).toBeTruthy();
    expect(parseAttachmentMessage(reboundUiNoSid!.body)?.storageId).toBe(modernSidNoSid);
    const reboundDbNoSid = mock.db.messages.find((m) => m.id === rowIdNoSid)!;
    const reboundDbPlain = await pqSession.decryptLocalStringWithSession(null, reboundDbNoSid.body, "msg", { allowLegacyPlaintext: true });
    expect(parseAttachmentMessage(reboundDbPlain)?.storageId).toBe(modernSidNoSid);

    // 9x-ii (Round-30/31 Important): Real relay delivery + RelayClient.prototype.ack verification!
    // Same-session deleteContact during:
    //   (A) async disk-check (attachmentInfo),
    //   (B) async verifyPersistedTransferRec decrypt (live slot with !needsPersistPatch), and
    //   (C) final await tauri.partialDelete(msgId)
    // MUST NOT resurrect deleted parent row into UI and MUST NOT ACK the relay queue_id!
    const connectFreshRelay31 = async (url: string, tag: string) => {
      act(() => store.connectRelay(url));
      const ws = FakeRelaySocket.last!;
      await act(async () => {
        ws.emit({
          type: "hello",
          server_name: `Relay${tag}`,
          nonce: `nr31_${tag}`,
          blob_bypass: { enabled: true, max_bytes: 64 * 1024 * 1024, max_total_bytes: 2 * 1024 * 1024 * 1024, ttl_secs: 604800 },
        });
        await waitFor(() =>
          expect(ws.sent.some((f) => f.type === "auth" || f.type === "register" || f.type === "resume")).toBe(true),
        );
        ws.emit({
          type: "auth_ok",
          token: `tok_r31_${tag}`,
          queued: 0,
          blob_bypass_enabled: true,
          blob_max_bytes: 64 * 1024 * 1024,
          device_sync_enabled: true,
          device_count: 2,
        });
      });
      await waitFor(() => expect(store.relayStatus).toBe("online"));
      return ws;
    };
    const ws31 = await connectFreshRelay31("wss://relay-r31.example", "31A");
    const ackedIds31 = () => ack27Spy.mock.calls.flatMap(([ids]) => (Array.isArray(ids) ? ids : []));

    // Sub-case A: Same-session deleteContact during async attachmentInfo on real relay delivery
    const peerDel30A = await pgp.generateIdentity({ name: "PeerDel30A", email: "del30a@example.org", passphrase: pass });
    const peerDel30AFpr = normalizeFpr(peerDel30A.fingerprint);
    let conDel30A!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conDel30A = await store.addContactFromKey(peerDel30A.publicKey, "PeerDel30A");
    });
    const dmRoomDel30A = `relay-dm:${[myFpr, peerDel30AFpr].sort().join(":")}`;
    const fidDelA = "30303030303030303030303030300002";
    const keyDelA = generateFileKey();
    const plainDelA = new Uint8Array(1024).fill(0xe2);
    const shaDelA = sha256BytesHex(plainDelA);
    const sidDelA = deriveLocalStorageId(peerDel30AFpr, fidDelA, { conversationKey: `c:${conDel30A.id}`, manifestSha256: shaDelA });
    const manDelA = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDelA,
      name: "r30-del-disk.bin",
      mime: "application/octet-stream",
      size: plainDelA.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaDelA,
      fileKeyB64: b64(keyDelA),
    };
    const encDelA0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidDelA, 0, plainDelA, 1);
    await tauri.attachmentPutChunk(sidDelA, 0, b64(encDelA0));
    await tauri.attachmentAssemble(sidDelA, 1);
    await tauri.attachmentMarkVerified(sidDelA, { format: "pga2", plainSize: plainDelA.byteLength, sha256: shaDelA, totalChunks: 1 });
    const msgIdDelA = randomMsgId();
    const rowIdDelA = rowIdNoSid + 1;
    mock.db.messages.push({
      id: rowIdDelA,
      contactId: conDel30A.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidDelA,
          storageId: sidDelA,
          name: manDelA.name,
          mime: manDelA.mime,
          size: manDelA.size,
          sha256: shaDelA,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: msgIdDelA,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerDel30AFpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    const ctDelA = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({ text: JSON.stringify(manDelA), from: peerDel30AFpr, roomId: dmRoomDel30A, msgId: msgIdDelA, recipients: [myFpr], ts: Date.now() }),
      store.identity!.publicKey,
      peerDel30A.privateKey,
      pass,
    );
    const blocksDelA = splitMessage(ctDelA, { msgId: msgIdDelA }).map((b) => b.text);
    const origAttInfo30 = tauri.attachmentInfo;
    let releaseDelADisk!: () => void;
    let delADiskPaused = false;
    const pauseDelADiskSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      const r = await origAttInfo30(sid);
      if (sid === sidDelA && !delADiskPaused) {
        delADiskPaused = true;
        await new Promise<void>((resolve) => {
          releaseDelADisk = resolve;
        });
      }
      return r;
    });
    act(() => {
      ws31.emit({ type: "message", from: peerDel30AFpr, msg_id: msgIdDelA, blocks: blocksDelA, queue_id: 9801, queued_at: Date.now() });
    });
    await waitFor(() => expect(delADiskPaused).toBe(true));
    await act(async () => {
      await store.deleteContact(conDel30A.id);
    });
    // Round-32 Minor: 在 deleteContact 自身 info toast 发出之后再采样基线，并显式等待 handleNetworkMessage 结束时写入的 error toast 完成信号！
    const toastsAfterDelA = store.toasts.length;
    releaseDelADisk();
    await waitFor(() =>
      expect(
        store.toasts.slice(toastsAfterDelA).some((t) => t.kind === "error" && /删除|清理|取消|中止|暂缓/.test(t.text)),
      ).toBe(true),
    );
    pauseDelADiskSpy.mockRestore();
    expect(ackedIds31()).not.toContain(9801);
    expect(store.messages[String(conDel30A.id)] ?? []).toHaveLength(0);

    // Sub-case B: Same-session deleteContact during verifyPersistedTransferRec decrypt while live slot exists with !needsPersistPatch
    const peerDel30B = await pgp.generateIdentity({ name: "PeerDel30B", email: "del30b@example.org", passphrase: pass });
    const peerDel30BFpr = normalizeFpr(peerDel30B.fingerprint);
    let conDel30B!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conDel30B = await store.addContactFromKey(peerDel30B.publicKey, "PeerDel30B");
    });
    const dmRoomDel30B = `relay-dm:${[myFpr, peerDel30BFpr].sort().join(":")}`;
    const fidDelB = "30303030303030303030303030300003";
    const keyDelB = generateFileKey();
    const plainDelB = new Uint8Array(2048).fill(0xe3);
    const shaDelB = sha256BytesHex(plainDelB);
    const sidDelB = deriveLocalStorageId(peerDel30BFpr, fidDelB, { conversationKey: `c:${conDel30B.id}`, manifestSha256: shaDelB });
    const manDelB = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDelB,
      name: "r30-del-dec.bin",
      mime: "application/octet-stream",
      size: plainDelB.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaDelB,
      fileKeyB64: b64(keyDelB),
    };
    const msgIdDelB = randomMsgId();
    const ctDelB = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({ text: JSON.stringify(manDelB), from: peerDel30BFpr, roomId: dmRoomDel30B, msgId: msgIdDelB, recipients: [myFpr], ts: Date.now() }),
      store.identity!.publicKey,
      peerDel30B.privateKey,
      pass,
    );
    const blocksDelB = splitMessage(ctDelB, { msgId: msgIdDelB }).map((b) => b.text);
    // Initial real relay receive creates parent + live slot with exact msgId/msgKey/sourceRelayUrl -> subsequent redelivery has !needsPersistPatch!
    act(() => {
      ws31.emit({ type: "message", from: peerDel30BFpr, msg_id: msgIdDelB, blocks: blocksDelB, queue_id: 98020, queued_at: Date.now() });
    });
    await waitFor(() => expect(ackedIds31()).toContain(98020));
    const delBPersistedPayload = mock.db.fileTransfers.get(sidDelB)!.payload;
    const origDec30 = pqSession.decryptLocalStringWithSession;
    let releaseDelBDec!: () => void;
    let delBDecPaused = false;
    const pauseDelBDecSpy = vi.spyOn(pqSession, "decryptLocalStringWithSession").mockImplementation(async (h, stored, scope, opts) => {
      const r = await origDec30(h, stored, scope, opts);
      if (stored === delBPersistedPayload && scope === "file-transfer" && !delBDecPaused) {
        delBDecPaused = true;
        await new Promise<void>((resolve) => {
          releaseDelBDec = resolve;
        });
      }
      return r;
    });
    act(() => {
      ws31.emit({ type: "message", from: peerDel30BFpr, msg_id: msgIdDelB, blocks: blocksDelB, queue_id: 9802, queued_at: Date.now() });
    });
    await waitFor(() => expect(delBDecPaused).toBe(true));
    await act(async () => {
      await store.deleteContact(conDel30B.id);
    });
    // Round-32 Minor: 采样 deleteContact 之后的基线并显式等待 handleNetworkMessage 的 error toast 完成信号
    const toastsAfterDelB = store.toasts.length;
    releaseDelBDec();
    await waitFor(() =>
      expect(
        store.toasts.slice(toastsAfterDelB).some((t) => t.kind === "error" && /删除|清理|取消|中止|暂缓/.test(t.text)),
      ).toBe(true),
    );
    pauseDelBDecSpy.mockRestore();
    expect(ackedIds31()).not.toContain(9802);
    expect(store.messages[String(conDel30B.id)] ?? []).toHaveLength(0);

    // Sub-case C (Round-31 Important): Same-session deleteContact during final await tauri.partialDelete(msgId) MUST NOT ACK!
    const peerDel30C = await pgp.generateIdentity({ name: "PeerDel30C", email: "del30c@example.org", passphrase: pass });
    const peerDel30CFpr = normalizeFpr(peerDel30C.fingerprint);
    let conDel30C!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conDel30C = await store.addContactFromKey(peerDel30C.publicKey, "PeerDel30C");
    });
    const dmRoomDel30C = `relay-dm:${[myFpr, peerDel30CFpr].sort().join(":")}`;
    const fidDelC = "30303030303030303030303030300004";
    const keyDelC = generateFileKey();
    const plainDelC = new Uint8Array(1024).fill(0xe4);
    const shaDelC = sha256BytesHex(plainDelC);
    const sidDelC = deriveLocalStorageId(peerDel30CFpr, fidDelC, { conversationKey: `c:${conDel30C.id}`, manifestSha256: shaDelC });
    const manDelC = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidDelC,
      name: "r31-del-partial.bin",
      mime: "application/octet-stream",
      size: plainDelC.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaDelC,
      fileKeyB64: b64(keyDelC),
    };
    const encDelC0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidDelC, 0, plainDelC, 1);
    await tauri.attachmentPutChunk(sidDelC, 0, b64(encDelC0));
    await tauri.attachmentAssemble(sidDelC, 1);
    await tauri.attachmentMarkVerified(sidDelC, { format: "pga2", plainSize: plainDelC.byteLength, sha256: shaDelC, totalChunks: 1 });
    const msgIdDelC = randomMsgId();
    const rowIdDelC = rowIdDelA + 1;
    mock.db.messages.push({
      id: rowIdDelC,
      contactId: conDel30C.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidDelC,
          storageId: sidDelC,
          name: manDelC.name,
          mime: manDelC.mime,
          size: manDelC.size,
          sha256: shaDelC,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: msgIdDelC,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerDel30CFpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    const ctDelC = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({ text: JSON.stringify(manDelC), from: peerDel30CFpr, roomId: dmRoomDel30C, msgId: msgIdDelC, recipients: [myFpr], ts: Date.now() }),
      store.identity!.publicKey,
      peerDel30C.privateKey,
      pass,
    );
    const blocksDelC = splitMessage(ctDelC, { msgId: msgIdDelC }).map((b) => b.text);
    const origPartialDel31 = tauri.partialDelete;
    let releaseDelCPartial!: () => void;
    let delCPartialPaused = false;
    const pauseDelCPartialSpy = vi.spyOn(tauri, "partialDelete").mockImplementation(async (mid, ep, tok) => {
      const r = await origPartialDel31(mid, ep, tok);
      if (mid === msgIdDelC && !delCPartialPaused) {
        delCPartialPaused = true;
        await new Promise<void>((resolve) => {
          releaseDelCPartial = resolve;
        });
      }
      return r;
    });
    act(() => {
      ws31.emit({ type: "message", from: peerDel30CFpr, msg_id: msgIdDelC, blocks: blocksDelC, queue_id: 9803, queued_at: Date.now() });
    });
    await waitFor(() => expect(delCPartialPaused).toBe(true));
    await act(async () => {
      await store.deleteContact(conDel30C.id);
    });
    // Round-32 Minor: 采样 deleteContact 之后的基线并显式等待 handleNetworkMessage 的 error toast 完成信号
    const toastsAfterDelC = store.toasts.length;
    releaseDelCPartial();
    await waitFor(() =>
      expect(
        store.toasts.slice(toastsAfterDelC).some((t) => t.kind === "error" && /删除|清理|取消|中止|暂缓/.test(t.text)),
      ).toBe(true),
    );
    pauseDelCPartialSpy.mockRestore();
    expect(ackedIds31()).not.toContain(9803);
    expect(store.messages[String(conDel30C.id)] ?? []).toHaveLength(0);

    // 9y-i (Round-31 Critical & Important):
    //   (A) Pending-deletion modern slot MUST be blocked on ultra-legacy (!storageId) cross-slot rebind even though
    //       raw fileId is live-referenced (NO messageUpdateBody, NO OOO retirement, NO ACK)!
    //   (B) Stale refresh() snapshot MUST NOT overwrite durable cross-slot messageUpdateBody rebind (refreshStateVersionRef)!
    const fidPend31 = "31313131313131313131313131310001";
    const keyPend31 = generateFileKey();
    const plainPend31 = new Uint8Array(2048).fill(0xf1);
    const shaPend31 = sha256BytesHex(plainPend31);
    const modernSidPend31 = deriveLocalStorageId(peer27Fpr, fidPend31, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaPend31,
    });
    const manPend31 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidPend31,
      name: "r31-pending-modern.bin",
      mime: "application/octet-stream",
      size: plainPend31.byteLength,
      chunkSize: 1024,
      totalChunks: 2,
      sha256: shaPend31,
      fileKeyB64: b64(keyPend31),
    };
    const encPend0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidPend31, 0, plainPend31.slice(0, 1024), 2);
    const encPend1 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidPend31, 1, plainPend31.slice(1024, 2048), 2);
    await tauri.attachmentPutChunk(modernSidPend31, 0, b64(encPend0));
    await tauri.attachmentPutChunk(modernSidPend31, 1, b64(encPend1));
    await tauri.attachmentAssemble(modernSidPend31, 2);
    await tauri.attachmentMarkVerified(modernSidPend31, { format: "pga2", plainSize: plainPend31.byteLength, sha256: shaPend31, totalChunks: 2 });
    const msgIdPend31 = randomMsgId();
    const rowIdPend31 = rowIdDelC + 1;
    mock.db.messages.push({
      id: rowIdPend31,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidPend31,
          name: manPend31.name,
          mime: manPend31.mime,
          size: manPend31.size,
          sha256: shaPend31,
          totalChunks: 2,
        }),
        "msg",
      ),
      msgId: msgIdPend31,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    const chunkPend0 = encryptFileChunk({
      fileKey: keyPend31,
      fileId: fidPend31,
      idx: 0,
      totalChunks: 2,
      fileSha256: shaPend31,
      plaintext: plainPend31.slice(0, 1024),
    });
    const oooPendBlocks = await sealDmFrame27(
      {
        kind: "pigeon-file-chunk",
        v: 1,
        fileId: fidPend31,
        idx: 0,
        totalChunks: 2,
        nonceB64: chunkPend0.nonceB64,
        ctB64: chunkPend0.ctB64,
      },
      randomMsgId(),
    );
    const oooPendRep = await act(async () => store.receivePaste(oooPendBlocks.join("\n\n"), con27.id));
    expect(oooPendRep.errors).toHaveLength(0);
    const oooPendKey = deriveLocalStorageId(peer27Fpr, fidPend31, { conversationKey: `c:${con27.id}` });
    expect([...mock.db.fileTransfers.keys()].some((k) => k.startsWith(`ooo_${oooPendKey}:`))).toBe(true);

    // Seed modernSidPend31 in pendingAttachmentDeletionsEnc and keep attachmentDelete failing on unlock so it stays queued in pendingAttachmentDeletionsRef!
    const pendEnc31 = await pqSession.encryptLocalStringWithSession(
      null,
      JSON.stringify([modernSidPend31]),
      "pending-att-deletions",
    );
    await tauri.settingsSet("pendingAttachmentDeletionsEnc", pendEnc31);
    const origAttDel31 = tauri.attachmentDelete;
    const blockPendAttDelSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === modernSidPend31) {
        throw new Error("simulated transient busy on pending modern slot delete");
      }
      return origAttDel31(sid, ep, tok);
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    const ws31b = await connectFreshRelay31("wss://relay-r31b.example", "31B");

    // Verify ultra-legacy parent is live in UI (so liveRef contains fidPend31 ONLY, NOT modernSidPend31!)
    const uiPendBefore = (store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdPend31);
    expect(uiPendBefore).toBeTruthy();
    expect(parseAttachmentMessage(uiPendBefore!.body)?.storageId).toBeUndefined();

    const blocksPend31 = await sealDmFrame27(manPend31, msgIdPend31);
    const rebindSpy31 = vi.spyOn(tauri, "messageUpdateBody");
    const toastsBeforePend31 = store.toasts.length;
    act(() => {
      ws31b.emit({ type: "message", from: peer27Fpr, msg_id: msgIdPend31, blocks: blocksPend31, queue_id: 9804, queued_at: Date.now() });
    });
    await waitFor(() =>
      expect(
        store.toasts.slice(toastsBeforePend31).some((t) => t.kind === "error" && /清理|暂缓|中止/.test(t.text)),
      ).toBe(true),
    );
    expect(rebindSpy31.mock.calls.filter(([id]) => id === rowIdPend31)).toHaveLength(0);
    expect(ackedIds31()).not.toContain(9804);
    expect([...mock.db.fileTransfers.keys()].some((k) => k.startsWith(`ooo_${oooPendKey}:`))).toBe(true);
    const uiPendAfter = (store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdPend31);
    expect(parseAttachmentMessage(uiPendAfter!.body)?.storageId).toBeUndefined();
    rebindSpy31.mockRestore();
    blockPendAttDelSpy.mockRestore();

    // 9y-i (B): Stale refresh() snapshot captured BEFORE durable cross-slot rebind MUST NOT overwrite the rebound storageId!
    const fidRefr31 = "31313131313131313131313131310002";
    const keyRefr31 = generateFileKey();
    const plainRefr31 = new Uint8Array(1024).fill(0xf2);
    const shaRefr31 = sha256BytesHex(plainRefr31);
    const modernSidRefr31 = deriveLocalStorageId(peer27Fpr, fidRefr31, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaRefr31,
    });
    const manRefr31 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidRefr31,
      name: "r31-rebind-refresh-ver.bin",
      mime: "application/octet-stream",
      size: plainRefr31.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaRefr31,
      fileKeyB64: b64(keyRefr31),
    };
    const encRefr0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, modernSidRefr31, 0, plainRefr31, 1);
    await tauri.attachmentPutChunk(modernSidRefr31, 0, b64(encRefr0));
    await tauri.attachmentAssemble(modernSidRefr31, 1);
    await tauri.attachmentMarkVerified(modernSidRefr31, { format: "pga2", plainSize: plainRefr31.byteLength, sha256: shaRefr31, totalChunks: 1 });
    const msgIdRefr31 = randomMsgId();
    const rowIdRefr31 = rowIdPend31 + 1;
    mock.db.messages.push({
      id: rowIdRefr31,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidRefr31,
          name: manRefr31.name,
          mime: manRefr31.mime,
          size: manRefr31.size,
          sha256: shaRefr31,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: msgIdRefr31,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    await act(async () => {
      await store.refresh();
    });
    expect(parseAttachmentMessage((store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdRefr31)!.body)?.storageId).toBeUndefined();

    const origMsgList31 = tauri.messagesListPage;
    let releaseStaleRefresh31!: () => void;
    let staleRefreshPaused31 = false;
    const pauseStaleRefreshSpy = vi.spyOn(tauri, "messagesListPage").mockImplementation(async (cid, options) => {
      const rows = await origMsgList31(cid, options);
      if (cid === con27.id && !staleRefreshPaused31) {
        staleRefreshPaused31 = true;
        await new Promise<void>((resolve) => {
          releaseStaleRefresh31 = resolve;
        });
      }
      return rows;
    });
    const staleRefreshPromise = store.refresh();
    await waitFor(() => expect(staleRefreshPaused31).toBe(true));

    const blocksRefr31 = await sealDmFrame27(manRefr31, msgIdRefr31);
    act(() => {
      ws31b.emit({ type: "message", from: peer27Fpr, msg_id: msgIdRefr31, blocks: blocksRefr31, queue_id: 9805, queued_at: Date.now() });
    });
    await waitFor(() => expect(ackedIds31()).toContain(9805));
    expect(
      parseAttachmentMessage((store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdRefr31)!.body)?.storageId,
    ).toBe(modernSidRefr31);

    releaseStaleRefresh31();
    await act(async () => {
      await staleRefreshPromise;
    });
    pauseStaleRefreshSpy.mockRestore();
    // Stale refresh() snapshot MUST have been dropped via refreshStateVersionRef, keeping modernSidRefr31 intact!
    expect(
      parseAttachmentMessage((store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdRefr31)!.body)?.storageId,
    ).toBe(modernSidRefr31);

    // 9z-i (Round-32 Critical & Important):
    //   (A) First-pass cleanup (deleteContact -> cleanupAttachmentsFromMessages) shares withFileSlotLock(sid) so
    //       concurrent offline re-import MUST wait for deletion to finish instead of reading stale completed disk copy
    //       and skipping all chunks!
    //   (B) lock() swaps deletingSlotsInFlightRef Map instance so a stale finally from session 1 NEVER decrements
    //       session 2's in-flight deletion guard on the same storageId!
    const peerR32 = await pgp.generateIdentity({ name: "PeerR32", email: "peerr32@example.org", passphrase: pass });
    const peerR32Fpr = normalizeFpr(peerR32.fingerprint);
    let conR32!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conR32 = await store.addContactFromKey(peerR32.publicKey, "PeerR32");
    });
    const dmRoomR32 = `relay-dm:${[myFpr, peerR32Fpr].sort().join(":")}`;
    const fidR32 = "32323232323232323232323232320001";
    const keyR32 = generateFileKey();
    const plainR32 = new Uint8Array(1024).fill(0xd5);
    const shaR32 = sha256BytesHex(plainR32);
    const legacySidR32 = deriveLocalStorageId(peerR32Fpr, fidR32);
    const manR32 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidR32,
      name: "r32-firstpass-lock.bin",
      mime: "application/octet-stream",
      size: plainR32.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaR32,
      fileKeyB64: b64(keyR32),
    };
    const encR32Legacy0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, legacySidR32, 0, plainR32, 1);
    await tauri.attachmentPutChunk(legacySidR32, 0, b64(encR32Legacy0));
    await tauri.attachmentAssemble(legacySidR32, 1);
    await tauri.attachmentMarkVerified(legacySidR32, { format: "pga2", plainSize: plainR32.byteLength, sha256: shaR32, totalChunks: 1 });
    const msgIdR32Old = randomMsgId();
    const rowIdR32Old = rowIdRefr31 + 1;
    mock.db.messages.push({
      id: rowIdR32Old,
      contactId: conR32.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidR32,
          storageId: legacySidR32,
          name: manR32.name,
          mime: manR32.mime,
          size: manR32.size,
          sha256: shaR32,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: msgIdR32Old,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerR32Fpr,
      channel: "relay",
      createdAt: Date.now() - 2000,
    });
    await act(async () => {
      await store.refresh();
    });
    const origAttDel32 = tauri.attachmentDelete;
    const origAttInfo32 = tauri.attachmentInfo;
    let releaseFirstPassDel32!: () => void;
    let firstPassDelPaused32 = false;
    let firstPassDelFinished32 = false;
    let infoReadBeforeDelFinished32 = false;
    const pauseFirstPassDelSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === legacySidR32 && !firstPassDelPaused32) {
        firstPassDelPaused32 = true;
        await new Promise<void>((resolve) => {
          releaseFirstPassDel32 = resolve;
        });
      }
      const r = await origAttDel32(sid, ep, tok);
      if (sid === legacySidR32) firstPassDelFinished32 = true;
      return r;
    });
    const trackInfoOrderSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      if (sid === legacySidR32 && firstPassDelPaused32 && !firstPassDelFinished32) {
        infoReadBeforeDelFinished32 = true;
      }
      return origAttInfo32(sid);
    });
    const delR32Promise = store.deleteContact(conR32.id);
    await waitFor(() => expect(firstPassDelPaused32).toBe(true));

    // Re-add peerR32 while first-pass deletion of legacySidR32 is paused inside withFileSlotLock(legacySidR32),
    // then start offline re-import of the same file (new msgId, full chunk 0)!
    let conR32Readded!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conR32Readded = await store.addContactFromKey(peerR32.publicKey, "PeerR32-Readded");
    });
    const modernSidR32 = deriveLocalStorageId(peerR32Fpr, fidR32, {
      conversationKey: `c:${conR32Readded.id}`,
      manifestSha256: shaR32,
    });
    const msgIdR32New = randomMsgId();
    const ctR32New = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({ text: JSON.stringify(manR32), from: peerR32Fpr, roomId: dmRoomR32, msgId: msgIdR32New, recipients: [myFpr], ts: Date.now() }),
      store.identity!.publicKey,
      peerR32.privateKey,
      pass,
    );
    const blocksR32New = splitMessage(ctR32New, { msgId: msgIdR32New }).map((b) => b.text);
    const chunkR32_0 = encryptFileChunk({
      fileKey: keyR32,
      fileId: fidR32,
      idx: 0,
      totalChunks: 1,
      fileSha256: shaR32,
      plaintext: plainR32,
    });
    const pf1R32 =
      formatOfflineStreamHeader(blocksR32New) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkR32_0.nonceB64, ctB64: chunkR32_0.ctB64 });

    const reimportR32Promise = store.importOfflineEncryptedFile(pf1R32, conR32Readded.id);
    // Flush microtasks while first-pass deletion still holds withFileSlotLock(legacySidR32):
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(infoReadBeforeDelFinished32).toBe(false);

    releaseFirstPassDel32();
    await act(async () => {
      await delR32Promise;
      await reimportR32Promise;
    });
    pauseFirstPassDelSpy.mockRestore();
    trackInfoOrderSpy.mockRestore();
    // Offline re-import MUST have waited for deletion, NOT adopted the deleted legacySidR32, and freshly verified modernSidR32!
    expect(infoReadBeforeDelFinished32).toBe(false);
    expect(mock.db.attMeta.has(legacySidR32)).toBe(false);
    expect((await tauri.attachmentInfo(modernSidR32)).verified).toBe(true);
    const importedRowR32 = (store.messages[String(conR32Readded.id)] ?? []).find((m) => m.msgId === msgIdR32New);
    expect(importedRowR32).toBeTruthy();
    expect(parseAttachmentMessage(importedRowR32!.body)?.storageId).toBe(modernSidR32);

    // 9z-i (B): Cross-session deletingSlotsInFlightRef isolation:
    // Old session's dangling finally MUST NOT decrement new session's deletingSlotsInFlightRef count on the same storageId!
    const peerIsoA = await pgp.generateIdentity({ name: "PeerIso32A", email: "iso32a@example.org", passphrase: pass });
    const peerIsoAFpr = normalizeFpr(peerIsoA.fingerprint);
    let conIsoA!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conIsoA = await store.addContactFromKey(peerIsoA.publicKey, "PeerIso32A");
    });
    const fidIso32 = "32323232323232323232323232320002";
    const keyIso32 = generateFileKey();
    const plainIso32 = new Uint8Array(1024).fill(0xd6);
    const shaIso32 = sha256BytesHex(plainIso32);
    const sharedSidIso32 = deriveLocalStorageId(peer27Fpr, fidIso32, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaIso32,
    });
    const manIso32 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidIso32,
      name: "r32-session-iso.bin",
      mime: "application/octet-stream",
      size: plainIso32.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaIso32,
      fileKeyB64: b64(keyIso32),
    };
    const encIso0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sharedSidIso32, 0, plainIso32, 1);
    await tauri.attachmentPutChunk(sharedSidIso32, 0, b64(encIso0));
    await tauri.attachmentAssemble(sharedSidIso32, 1);
    await tauri.attachmentMarkVerified(sharedSidIso32, { format: "pga2", plainSize: plainIso32.byteLength, sha256: shaIso32, totalChunks: 1 });
    const rowIdIsoS1 = rowIdR32Old + 1;
    mock.db.messages.push({
      id: rowIdIsoS1,
      contactId: conIsoA.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidIso32,
          storageId: sharedSidIso32,
          name: manIso32.name,
          mime: manIso32.mime,
          size: manIso32.size,
          sha256: shaIso32,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: randomMsgId(),
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerIsoAFpr,
      channel: "relay",
      createdAt: Date.now() - 2000,
    });
    await act(async () => {
      await store.refresh();
    });
    let releaseIsoS1Del!: () => void;
    let isoS1DelPaused = false;
    let releaseIsoS2Del!: () => void;
    let isoS2DelPaused = false;
    let isoDelCallCount = 0;
    const pauseIsoDelSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === sharedSidIso32) {
        isoDelCallCount += 1;
        if (isoDelCallCount === 1) {
          isoS1DelPaused = true;
          await new Promise<void>((resolve) => {
            releaseIsoS1Del = resolve;
          });
          // Throw so session 1's stale call doesn't actually delete session 2's mock disk entry (real backend blocks via writeToken/epoch)
          throw new Error("stale session 1 write rejected");
        }
        if (isoDelCallCount === 2) {
          isoS2DelPaused = true;
          await new Promise<void>((resolve) => {
            releaseIsoS2Del = resolve;
          });
        }
      }
      return origAttDel32(sid, ep, tok);
    });
    const isoS1DelPromise = store.deleteContact(conIsoA.id).catch(() => {});
    await waitFor(() => expect(isoS1DelPaused).toBe(true));

    // Lock & unlock into session 2 while session 1's attachmentDelete(sharedSidIso32) is still suspended!
    // Note: on unlock, prepareUnlockedWorkspace sees sharedSidIso32 in pendingAttachmentDeletionsEnc and tries deleting it
    // (which will pause as call #2 on session 2's NEW deletingSlotsInFlightRef map!).
    // Seed an ultra-legacy parent in con27 (no storageId) so we can verify session 2's deletingSlotsInFlightRef stays active!
    const msgIdIsoLegacy = randomMsgId();
    const rowIdIsoLegacy = rowIdIsoS1 + 1;
    mock.db.messages.push({
      id: rowIdIsoLegacy,
      contactId: con27.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidIso32,
          name: manIso32.name,
          mime: manIso32.mime,
          size: manIso32.size,
          sha256: shaIso32,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: msgIdIsoLegacy,
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peer27Fpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    const unlockS2Promise = store.unlock(pass);
    await waitFor(() => expect(isoS2DelPaused).toBe(true));
    // Release session 1's stale deletion -> its finally MUST only decrement session 1's discarded Map, NOT session 2's Map!
    releaseIsoS1Del();
    await act(async () => {
      await isoS1DelPromise;
    });
    // Now release session 2's unlock deletion so unlock finishes cleanly!
    releaseIsoS2Del();
    await act(async () => {
      await unlockS2Promise;
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    pauseIsoDelSpy.mockRestore();
    // Session 2's unlock cleanup deleted sharedSidIso32 cleanly (not broken by session 1's stale finally)!
    expect(mock.db.attMeta.has(sharedSidIso32)).toBe(false);

    // Verify in-session isolation directly with a live session-2 in-flight deletion while stale session-1 finally fires:
    // Start session-2 deletion (paused), start lock/unlock (session 3), start session-3 deletion (paused), release session-2 finally,
    // and assert manifest for sharedSidIso32 in session 3 is STILL blocked by session 3's deletingSlotsInFlightRef!
    const peerIsoB = await pgp.generateIdentity({ name: "PeerIso32B", email: "iso32b@example.org", passphrase: pass });
    const peerIsoBFpr = normalizeFpr(peerIsoB.fingerprint);
    let conIsoB!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conIsoB = await store.addContactFromKey(peerIsoB.publicKey, "PeerIso32B");
    });
    const peerIsoC = await pgp.generateIdentity({ name: "PeerIso32C", email: "iso32c@example.org", passphrase: pass });
    const peerIsoCFpr = normalizeFpr(peerIsoC.fingerprint);
    let conIsoC!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conIsoC = await store.addContactFromKey(peerIsoC.publicKey, "PeerIso32C");
    });
    const fidIso32B = "32323232323232323232323232320003";
    const keyIso32B = generateFileKey();
    const plainIso32B = new Uint8Array(1024).fill(0xd7);
    const shaIso32B = sha256BytesHex(plainIso32B);
    const sidIso32B = deriveLocalStorageId(peer27Fpr, fidIso32B, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaIso32B,
    });
    const encIsoB0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, sidIso32B, 0, plainIso32B, 1);
    await tauri.attachmentPutChunk(sidIso32B, 0, b64(encIsoB0));
    await tauri.attachmentAssemble(sidIso32B, 1);
    await tauri.attachmentMarkVerified(sidIso32B, { format: "pga2", plainSize: plainIso32B.byteLength, sha256: shaIso32B, totalChunks: 1 });
    // Reference sidIso32B in conIsoB AND conIsoC (so after deleting conIsoB, conIsoC still prevents immediate deletion until conIsoC is deleted in session 3? Better: delete conIsoB in S2 paused, then in S3 add & delete conIsoC paused on tombstone-failed path so pendingAttachmentDeletionsRef doesn't mask deletingSlotsInFlightRef!)
    const rowIdIsoB = rowIdIsoLegacy + 1;
    mock.db.messages.push({
      id: rowIdIsoB,
      contactId: conIsoB.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidIso32B,
          storageId: sidIso32B,
          name: "r32-iso-b.bin",
          mime: "application/octet-stream",
          size: plainIso32B.byteLength,
          sha256: shaIso32B,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: randomMsgId(),
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerIsoBFpr,
      channel: "relay",
      createdAt: Date.now() - 2000,
    });
    await act(async () => {
      await store.refresh();
    });
    let releaseIsoB1!: () => void;
    let isoB1Paused = false;
    let releaseIsoB2!: () => void;
    let isoB2Paused = false;
    let isoBCall = 0;
    const pauseIsoBSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === sidIso32B) {
        isoBCall += 1;
        if (isoBCall === 1) {
          isoB1Paused = true;
          await new Promise<void>((resolve) => {
            releaseIsoB1 = resolve;
          });
          throw new Error("stale session 2 write rejected");
        }
        if (isoBCall === 2) {
          isoB2Paused = true;
          await new Promise<void>((resolve) => {
            releaseIsoB2 = resolve;
          });
        }
      }
      return origAttDel32(sid, ep, tok);
    });
    const delIsoBPromise = store.deleteContact(conIsoB.id).catch(() => {});
    await waitFor(() => expect(isoB1Paused).toBe(true));
    // Re-add message referencing sidIso32B in conIsoC so unlock keeps sidIso32B alive in session 3!
    mock.db.messages.push({
      id: rowIdIsoB + 1,
      contactId: conIsoC.id,
      groupId: null,
      direction: "in",
      body: await pqSession.encryptLocalStringWithSession(
        null,
        encodeAttachmentMessage({
          fileId: fidIso32B,
          storageId: sidIso32B,
          name: "r32-iso-b.bin",
          mime: "application/octet-stream",
          size: plainIso32B.byteLength,
          sha256: shaIso32B,
          totalChunks: 1,
        }),
        "msg",
      ),
      msgId: randomMsgId(),
      blocks: [],
      signatureOk: true,
      status: "local",
      senderFpr: peerIsoCFpr,
      channel: "relay",
      createdAt: Date.now() - 1000,
    });
    act(() => store.lock());
    await waitFor(() => expect(store.unlocked).toBe(false));
    await act(async () => {
      await store.unlock(pass);
    });
    await waitFor(() => expect(store.unlocked).toBe(true));
    // Now delete conIsoC in session 3 -> enters session 3's withFileSlotLock & deletingSlotsInFlightRef and pauses as call #2!
    const delIsoCPromise = store.deleteContact(conIsoC.id);
    await waitFor(() => expect(isoB2Paused).toBe(true));
    // Release stale session 2's finally while session 3's deletion is active!
    releaseIsoB1();
    await act(async () => {
      await delIsoBPromise;
    });
    // While session 3's deletion is STILL paused AFTER stale session 2's finally completed, start an offline import for sidIso32B:
    // Session 3's isolated slot lock & deletingSlotsInFlightRef MUST still hold (must NOT read attachmentInfo before session 3 finishes deleting)!
    const manIso32B = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidIso32B,
      name: "r32-iso-b.bin",
      mime: "application/octet-stream",
      size: plainIso32B.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaIso32B,
      fileKeyB64: b64(keyIso32B),
    };
    const msgIdIso32BNew = randomMsgId();
    const blocksIso32BNew = await sealDmFrame27(manIso32B, msgIdIso32BNew);
    const chunkIso32B_0 = encryptFileChunk({
      fileKey: keyIso32B,
      fileId: fidIso32B,
      idx: 0,
      totalChunks: 1,
      fileSha256: shaIso32B,
      plaintext: plainIso32B,
    });
    const pf1Iso32B =
      formatOfflineStreamHeader(blocksIso32BNew) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkIso32B_0.nonceB64, ctB64: chunkIso32B_0.ctB64 });
    let isoB2Finished = false;
    let infoReadWhileS3DelPaused = false;
    const trackIsoBInfoSpy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      if (sid === sidIso32B && !isoB2Finished) {
        infoReadWhileS3DelPaused = true;
      }
      return origAttInfo32(sid);
    });
    const reimportIsoBPromise = store.importOfflineEncryptedFile(pf1Iso32B, con27.id);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(infoReadWhileS3DelPaused).toBe(false);
    // Release session 3's deletion and confirm it deletes the old copy BEFORE reimport runs and verifies a fresh copy!
    isoB2Finished = true;
    releaseIsoB2();
    await act(async () => {
      await delIsoCPromise;
      await reimportIsoBPromise;
    });
    pauseIsoBSpy.mockRestore();
    trackIsoBInfoSpy.mockRestore();
    expect(infoReadWhileS3DelPaused).toBe(false);
    expect((await tauri.attachmentInfo(sidIso32B)).verified).toBe(true);
    expect((store.messages[String(con27.id)] ?? []).some((m) => m.msgId === msgIdIso32BNew)).toBe(true);

    // 9z-i (C) (Round-32 Important): retryMessage old-slot attachmentDelete MUST pass beforeAttempt guard to
    // withSameSessionEpochRetry so if the old slot becomes live-referenced before an epoch-mismatch retry,
    // the destructive second attachmentDelete attempt is aborted and the verified copy is preserved!
    const ws32c = await connectFreshRelay31("wss://relay-r32c.example", "32C");
    const origSend32c = ws32c.send.bind(ws32c);
    ws32c.send = (raw: string) => {
      origSend32c(raw);
      try {
        const frame = JSON.parse(raw) as { type?: string; msg_id?: string; to?: string };
        if (frame.type === "send" && frame.msg_id) {
          queueMicrotask(() => ws32c.emit({ type: "sent_ack", msg_id: frame.msg_id, to: frame.to, queued: true }));
        }
      } catch {
        // ignore
      }
    };
    const fidRetry32 = "32323232323232323232323232320004";
    const plainRetry32 = new Uint8Array(1024).fill(0xd8);
    const shaRetry32 = sha256BytesHex(plainRetry32);
    const oldSidRetry32 = deriveLocalStorageId(myFpr, fidRetry32, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaRetry32,
    });
    const encRetry0 = await pqSession.encryptLocalAttachmentChunkWithSession(null, oldSidRetry32, 0, plainRetry32, 1);
    await tauri.attachmentPutChunk(oldSidRetry32, 0, b64(encRetry0));
    await tauri.attachmentAssemble(oldSidRetry32, 1);
    await tauri.attachmentMarkVerified(oldSidRetry32, { format: "pga2", plainSize: plainRetry32.byteLength, sha256: shaRetry32, totalChunks: 1 });
    const rowIdRetryFailed = rowIdIsoB + 10;
    const retryFailedPlainBody = encodeAttachmentMessage({
      fileId: fidRetry32,
      storageId: oldSidRetry32,
      name: "r32-retry-guard.bin",
      mime: "application/octet-stream",
      size: plainRetry32.byteLength,
      sha256: shaRetry32,
      totalChunks: 1,
    });
    mock.db.messages.push({
      id: rowIdRetryFailed,
      contactId: con27.id,
      groupId: null,
      direction: "out",
      body: await pqSession.encryptLocalStringWithSession(null, retryFailedPlainBody, "msg"),
      msgId: randomMsgId(),
      blocks: [],
      signatureOk: true,
      status: "failed",
      senderFpr: myFpr,
      channel: "relay",
      createdAt: Date.now() - 2000,
    });
    await act(async () => {
      await store.refresh();
    });
    const failedMsgRetry32 = (store.messages[String(con27.id)] ?? []).find((m) => m.id === rowIdRetryFailed)!;
    expect(failedMsgRetry32).toBeTruthy();

    let retryAttDelCalls = 0;
    const epochBeforeRetry32 = mock.db.workspaceEpoch;
    const retryEpochGuardSpy = vi.spyOn(tauri, "attachmentDelete").mockImplementation(async (sid, ep, tok) => {
      if (sid === oldSidRetry32) {
        retryAttDelCalls += 1;
        if (retryAttDelCalls === 1) {
          // Trigger REAL same-session workspaceEpoch advance via clearWipePassphrase AND add a live reference to oldSidRetry32 before epoch retry!
          await store.clearWipePassphrase(pass);
          mock.db.messages.push({
            id: rowIdRetryFailed + 1,
            contactId: con27.id,
            groupId: null,
            direction: "out",
            body: await pqSession.encryptLocalStringWithSession(null, retryFailedPlainBody, "msg"),
            msgId: randomMsgId(),
            blocks: [],
            signatureOk: true,
            status: "sent",
            senderFpr: myFpr,
            channel: "relay",
            createdAt: Date.now(),
          });
          await store.refresh();
          throw new Error("WORKSPACE_EPOCH_MISMATCH: simulated epoch bump before retry");
        }
      }
      return origAttDel32(sid, ep, tok);
    });
    await act(async () => {
      await store.retryMessage(failedMsgRetry32);
    });
    retryEpochGuardSpy.mockRestore();
    expect(mock.db.workspaceEpoch).not.toBe(epochBeforeRetry32);
    // beforeAttempt MUST have aborted the epoch retry so attachmentDelete was called ONLY once and oldSidRetry32 survived!
    expect(retryAttDelCalls).toBe(1);
    expect((await tauri.attachmentInfo(oldSidRetry32)).verified).toBe(true);

    // 9z-ii (Round-33 Critical): importOfflineEncryptedFile final & post-error verified-disk checks MUST run inside
    // withFileSlotLock with slotPhysicalDeleteGenRef + live-owner guards so a stale {exists:true, verified:true}
    // attachmentInfo snapshot NEVER reports success when deleteContact runs concurrently!
    const peerR33 = await pgp.generateIdentity({ name: "PeerR33", email: "peerr33@example.org", passphrase: pass });
    const peerR33Fpr = normalizeFpr(peerR33.fingerprint);
    let conR33!: Awaited<ReturnType<typeof store.addContactFromKey>>;
    await act(async () => {
      conR33 = await store.addContactFromKey(peerR33.publicKey, "PeerR33");
    });
    const dmRoomR33 = `relay-dm:${[myFpr, peerR33Fpr].sort().join(":")}`;
    const fidR33 = "33333333333333333333333333330001";
    const keyR33 = generateFileKey();
    const plainR33 = new Uint8Array(1024).fill(0xc9);
    const shaR33 = sha256BytesHex(plainR33);
    const sidR33 = deriveLocalStorageId(peerR33Fpr, fidR33, {
      conversationKey: `c:${conR33.id}`,
      manifestSha256: shaR33,
    });
    const manR33 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidR33,
      name: "r33-final-delgen.bin",
      mime: "application/octet-stream",
      size: plainR33.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaR33,
      fileKeyB64: b64(keyR33),
    };
    const msgIdR33 = randomMsgId();
    const ctR33 = await pgp.encryptAndSignWithKey(
      pgp.encodePgpContext({ text: JSON.stringify(manR33), from: peerR33Fpr, roomId: dmRoomR33, msgId: msgIdR33, recipients: [myFpr], ts: Date.now() }),
      store.identity!.publicKey,
      peerR33.privateKey,
      pass,
    );
    const blocksR33 = splitMessage(ctR33, { msgId: msgIdR33 }).map((b) => b.text);
    const chunkR33_0 = encryptFileChunk({
      fileKey: keyR33,
      fileId: fidR33,
      idx: 0,
      totalChunks: 1,
      fileSha256: shaR33,
      plaintext: plainR33,
    });
    const pf1R33 =
      formatOfflineStreamHeader(blocksR33) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkR33_0.nonceB64, ctB64: chunkR33_0.ctB64 });

    let releaseFinalInfo33!: () => void;
    let finalInfoPaused33 = false;
    const pauseFinalInfo33Spy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      const snap = await origAttInfo32(sid);
      // Pause specifically on the post-finalization verified attachmentInfo inside isSlotVerifiedCompletedLocked!
      if (sid === sidR33 && snap.exists && snap.verified === true && !finalInfoPaused33) {
        finalInfoPaused33 = true;
        await new Promise<void>((resolve) => {
          releaseFinalInfo33 = resolve;
        });
      }
      return snap;
    });
    const r33ImportPromise = store.importOfflineEncryptedFile(pf1R33, conR33.id).then(
      () => null,
      (e) => e,
    );
    await waitFor(() => expect(finalInfoPaused33).toBe(true));
    // Delete conR33 while final isSlotVerifiedCompletedLocked holds withFileSlotLock(sidR33) ->
    // bumps slotPhysicalDeleteGenRef, deletes contact/parent, and queues serialized cleanup!
    await act(async () => {
      await store.deleteContact(conR33.id);
    });
    const toastsAfterDelR33 = store.toasts.length;
    releaseFinalInfo33();
    const r33ImportErr = await act(async () => r33ImportPromise);
    pauseFinalInfo33Spy.mockRestore();
    // Stale {exists:true, verified:true} snapshot MUST be rejected (NO success toast)!
    expect(r33ImportErr).toBeTruthy();
    expect(String(r33ImportErr)).toMatch(/已删除|正在清理|已中止/);
    expect(store.toasts.slice(toastsAfterDelR33).some((t) => t.kind === "success")).toBe(false);
    // And the queued serialized deletion MUST finish deleting sidR33 after the slot lock is released!
    await waitFor(() => expect(mock.db.attMeta.has(sidR33)).toBe(false));

    // 9z-iii (Round-34 Critical): Real I/O error inside verifyAssembledFileIntegrity during final check MUST fail-closed
    // WITHOUT triggering rollbackIncompleteImport (must preserve verified disk copy, parent message, and skip attachmentDelete)!
    const fidR34 = "34343434343434343434343434340001";
    const keyR34 = generateFileKey();
    const plainR34 = new Uint8Array(1024).fill(0xca);
    const shaR34 = sha256BytesHex(plainR34);
    const sidR34 = deriveLocalStorageId(peer27Fpr, fidR34, {
      conversationKey: `c:${con27.id}`,
      manifestSha256: shaR34,
    });
    const manR34 = {
      kind: "pigeon-file-manifest" as const,
      v: 1 as const,
      fileId: fidR34,
      name: "r34-ioerr-failclosed.bin",
      mime: "application/octet-stream",
      size: plainR34.byteLength,
      chunkSize: 1024,
      totalChunks: 1,
      sha256: shaR34,
      fileKeyB64: b64(keyR34),
    };
    const msgIdR34 = randomMsgId();
    const blocksR34 = await sealDmFrame27(manR34, msgIdR34);
    const chunkR34_0 = encryptFileChunk({
      fileKey: keyR34,
      fileId: fidR34,
      idx: 0,
      totalChunks: 1,
      fileSha256: shaR34,
      plaintext: plainR34,
    });
    const pf1R34 =
      formatOfflineStreamHeader(blocksR34) +
      formatOfflineStreamChunk({ idx: 0, nonceB64: chunkR34_0.nonceB64, ctB64: chunkR34_0.ctB64 });

    let strippedMetaOnce34 = false;
    const stripMetaR34Spy = vi.spyOn(tauri, "attachmentInfo").mockImplementation(async (sid) => {
      const snap = await origAttInfo32(sid);
      if (sid === sidR34 && snap.exists && snap.verified === true && !strippedMetaOnce34) {
        strippedMetaOnce34 = true;
        return { ...snap, plainSize: null, sha256: null };
      }
      return snap;
    });
    const origReadChunk34 = tauri.attachmentReadChunk;
    const failReadChunkR34Spy = vi.spyOn(tauri, "attachmentReadChunk").mockImplementation(async (sid, offset, len) => {
      if (sid === sidR34 && strippedMetaOnce34) {
        throw new Error("EIO: transient disk read error during verifyAssembledFileIntegrity");
      }
      return origReadChunk34(sid, offset, len);
    });
    const trackDelR34Spy = vi.spyOn(tauri, "attachmentDelete");
    const r34Err = await act(async () =>
      store.importOfflineEncryptedFile(pf1R34, con27.id).then(
        () => null,
        (e) => e,
      ),
    );
    stripMetaR34Spy.mockRestore();
    failReadChunkR34Spy.mockRestore();
    expect(strippedMetaOnce34).toBe(true);
    expect(r34Err).toBeTruthy();
    expect(String(r34Err)).toMatch(/读取错误|保留本地副本|EIO/);
    // Fail-closed: rollback MUST NOT have deleted sidR34 or its parent message!
    expect(trackDelR34Spy.mock.calls.filter(([sid]) => sid === sidR34)).toHaveLength(0);
    expect(mock.db.attMeta.has(sidR34)).toBe(true);
    expect((await tauri.attachmentInfo(sidR34)).verified).toBe(true);
    expect(mock.db.messages.some((m) => m.msgId === msgIdR34)).toBe(true);
    expect((store.messages[String(con27.id)] ?? []).some((m) => m.msgId === msgIdR34)).toBe(true);
    trackDelR34Spy.mockRestore();

    ack27Spy.mockRestore();
  }, 90000);
});
