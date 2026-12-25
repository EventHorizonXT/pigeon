// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import {
  downloadEncryptedRelayBlob,
  packEncryptedBlobContainer,
  relayHttpOriginFromWsUrl,
  sha256BytesHex,
  unpackEncryptedBlobContainer,
  uploadEncryptedRelayBlob,
} from "../lib/blobBypass";
import { isAnimatedWebpOrApngBytes, maybeCompressImageFile } from "../lib/imageCompress";
import { encryptFileChunkRaw, decryptFileChunkRaw, generateFileId, generateFileKey, FILE_CHUNK_SIZE } from "../lib/fileTransfer";
import { b64 } from "../lib/bundle";
import { splitMessage } from "../lib/envelope";
import { createMockTauriDb } from "./mockTauriDb";
import { StoreProvider, useStore } from "../lib/store";
import * as pgp from "../lib/pgp";
import type { WebSocketLike } from "../lib/relay";
import ServerModal from "../components/ServerModal";

let mock = createMockTauriDb();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: Record<string, unknown>) => mock.invoke(cmd, args),
}));

class FakeRelaySocket implements WebSocketLike {
  static last: FakeRelaySocket | null = null;
  sent: Array<Record<string, unknown>> = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor() {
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
      failBlobUpload = true;
      ws.sent.length = 0;
      await act(async () => {
        await store.retryMessage(lastOutMsg);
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
});
