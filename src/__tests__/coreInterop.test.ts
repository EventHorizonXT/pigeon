import { describe, expect, it } from "vitest";
import * as ed from "@noble/curves/ed25519.js";
import tsGoldenVectorsJson from "../../pigeon-core/fixtures/ts_golden_vectors.json";
import rustGoldenVectorsJson from "../../pigeon-core/fixtures/rust_golden_vectors.json";
import { b64, toHex, unb64, type PqKeyring } from "../lib/bundle";
import { crc32, crc32Hex } from "../lib/crc32";
import {
  assemble,
  parseBlocks,
  splitMessage,
  splitMessageForNetwork,
  type NetworkBlockLimits,
} from "../lib/envelope";
import {
  FILE_CHUNK_SIZE,
  MAX_LEGACY_OFFLINE_JSON_BYTES,
  MAX_OFFLINE_STREAM_LINE_BYTES,
  buildOfflineCipherFile,
  decryptFileChunk,
  deriveLocalStorageId,
  encryptFileChunk,
  formatOfflineStreamChunk,
  parseOfflineCipherFile,
  streamParseOfflineCipherFile,
  type OfflineEncryptedChunk,
} from "../lib/fileTransfer";
import {
  LOCAL_ENC_PREFIX,
  LocalAttachmentIntegrityError,
  decryptLocalAttachmentChunkDetailed,
  decryptLocalString,
  deriveLocalDek,
  encryptLocalAttachmentChunk,
  encryptLocalString,
  streamDecryptLocalAttachment,
} from "../lib/localCrypto";
import {
  HKDF_MAX_OUTPUT_LEN,
  aeadDecrypt,
  aeadEncrypt,
  deriveKey,
  dsaKeygen,
  dsaSign,
  dsaVerify,
  ed25519Verify,
  hybridCombine,
  kemDecapsulate,
  kemEncapsulate,
  kemKeygen,
  sha256,
  x25519Keygen,
  x25519Shared,
} from "../lib/pq";
import {
  createPrimaryPassphraseVerifier,
  createWipeVerifier,
  inspectWipeVerifier,
  verifyPrimaryPassphrase,
  verifyPrimaryPassphraseDetailed,
  verifyWipePassphrase,
  verifyWipePassphraseDetailed,
} from "../lib/wipeProtection";

interface GoldenVectors {
  schemaVersion: number;
  producer: "typescript" | "rust";
  mlkem768: {
    seedHex: string;
    publicKeyB64: string;
    secretKeyB64: string;
    ciphertextB64: string;
    sharedSecretHex: string;
  };
  x25519AndHybrid: {
    aliceSeedHex: string;
    alicePkHex: string;
    bobSeedHex: string;
    bobPkHex: string;
    sharedSecretHex: string;
    hybridCombinedHex: string;
  };
  signatures: {
    messageHex: string;
    mldsa65SeedHex: string;
    mldsa65PkB64: string;
    mldsa65SkB64: string;
    mldsa65SigB64: string;
    ed25519SeedHex: string;
    ed25519PkHex: string;
    ed25519SigHex: string;
  };
  hkdfAndAead: {
    ikmHex: string;
    saltHex: string;
    info: string;
    derivedKeyHex: string;
    derivedKey64Hex: string;
    nonceHex: string;
    aadHex: string;
    plaintextHex: string;
    ctWithAadHex: string;
    ctNoAadHex: string;
    ctEmptyWithAadHex: string;
    ctEmptyNoAadHex: string;
  };
  kdfWipe: {
    wipePassphrase: string;
    wrongPassphrase: string;
    wipeIters: number;
    wipeVerifierJson: string;
    primaryPassphrase: string;
    primaryIters: number;
    primaryVerifierJson: string;
    corruptedVerifiers: string[];
  };
  crc32AndEnvelope: {
    crcCases: Array<{ inputHex: string; crc32: number; hex: string }>;
    msgId: string;
    payloadHex: string;
    chunkSize: number;
    blocks: string[];
    tamperedBlock2: string;
    emptyBlock: string;
    netPayloadHex: string;
    netLimits: NetworkBlockLimits;
    netPreferredChunkSize: number;
    netMsgId: string;
    netBlocks: string[];
  };
  localCrypto: {
    dekHex: string;
    aadScope: string;
    plainString: string;
    encryptedString: string;
    storageId: string;
    attachmentChunkSize: number;
    attachmentPlainHex: string;
    attachmentSha256: string;
    pga2FramesB64: string;
    pga2TotalChunks: number;
    pga2EmptyFrameB64: string;
    pga1SingleFrameB64: string;
    pga1PlainHex: string;
  };
  fileV1: {
    senderFpr: string;
    conversationKey: string;
    fileId: string;
    storageIdV1: string;
    storageIdV2: string;
    fileKeyHex: string;
    plainHex: string;
    fileSha256: string;
    chunkSize: number;
    totalChunks: number;
    manifestBlocks: string[];
    chunks: OfflineEncryptedChunk[];
    pf1Text: string;
    legacyJsonText: string;
  };
}

const TS_GOLDEN_VECTORS = tsGoldenVectorsJson as GoldenVectors;
const RUST_GOLDEN_VECTORS = rustGoldenVectorsJson as GoldenVectors;

function fromHex(hexStr: string): Uint8Array {
  if (hexStr.length % 2 !== 0) throw new Error(`Invalid hex length: ${hexStr.length}`);
  const out = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function makeFakeKeyringForDek(edSk: Uint8Array, mldsaSk: Uint8Array): PqKeyring {
  return {
    edPk: "",
    edSk: b64(edSk),
    mldsaPk: "",
    mldsaSk: b64(mldsaSk),
    kem: { pk: "", sk: "", xPk: "", xSk: "", createdAt: 0 },
    kemRetiring: null,
    createdAt: 0,
  };
}

async function generateTsGoldenVectors(): Promise<GoldenVectors> {
  const enc = new TextEncoder();

  // 1. ML-KEM-768
  const kemSeed = Uint8Array.from({ length: 64 }, (_, i) => (i * 7 + 19) & 0xff);
  const kemKp = kemKeygen(kemSeed);
  const kemEnc = kemEncapsulate(kemKp.publicKey);

  // 2. X25519 + hybridCombine
  const aliceSeed = Uint8Array.from({ length: 32 }, (_, i) => (i * 3 + 5) & 0xff);
  const bobSeed = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 9) & 0xff);
  const alice = x25519Keygen(aliceSeed);
  const bob = x25519Keygen(bobSeed);
  const ssX = x25519Shared(alice.secretKey, bob.publicKey);
  const combined = hybridCombine(kemEnc.sharedSecret, ssX, kemEnc.cipherText, kemKp.publicKey);

  // 3. ML-DSA-65 + Ed25519
  const message = enc.encode("TypeScript -> Rust pigeon-core 双向抗量子互通测试 🕊️");
  const dsaSeed = Uint8Array.from({ length: 32 }, (_, i) => (i * 17 + 13) & 0xff);
  const dsaKp = dsaKeygen(dsaSeed);
  const dsaSig = dsaSign(dsaKp.secretKey, message);

  const edSeed = Uint8Array.from({ length: 32 }, (_, i) => (i * 23 + 4) & 0xff);
  const edPk = ed.ed25519.getPublicKey(edSeed);
  const edSig = ed.ed25519.sign(message, edSeed);

  // 4. HKDF-SHA256 + XChaCha20-Poly1305
  const ikm = Uint8Array.from({ length: 32 }, (_, i) => (0x30 + i) & 0xff);
  const salt = Uint8Array.from({ length: 16 }, (_, i) => (0x80 + i) & 0xff);
  const info = "pigeon/interop/hkdf/v1";
  const dk32 = deriveKey(ikm, salt, info, 32);
  const dk64 = deriveKey(ikm, salt, info, 64);
  const nonce = Uint8Array.from({ length: 24 }, (_, i) => (0x20 + i) & 0xff);
  const aad = enc.encode("pigeon-aead-aad-v1");
  const plaintext = enc.encode("密鸽 TypeScript AEAD 测试载荷");
  const ctWithAad = aeadEncrypt(dk32, nonce, plaintext, aad);
  const ctNoAad = aeadEncrypt(dk32, nonce, plaintext);
  const ctEmptyWithAad = aeadEncrypt(dk32, nonce, new Uint8Array(0), aad);
  const ctEmptyNoAad = aeadEncrypt(dk32, nonce, new Uint8Array(0));

  // 5. PBKDF2-SHA256 wipe & primary verifiers
  const wipePassphrase = "Backup-Wipe#2026-密鸽";
  const wrongPassphrase = "Backup-Wipe#2026-错";
  const wipeIters = 12_000;
  const wipeVerifierJson = await createWipeVerifier(wipePassphrase, wipeIters);
  const primaryPassphrase = "Primary-Vault#2026-密鸽";
  const primaryIters = 12_000;
  const primaryVerifierJson = await createPrimaryPassphraseVerifier(primaryPassphrase, primaryIters);

  const salt16 = b64(new Uint8Array(16).fill(0x5a));
  const hash32 = b64(new Uint8Array(32).fill(0xa5));
  const corruptedVerifiers = [
    "z".repeat(4097),
    "{not-json",
    JSON.stringify({ v: 2, alg: "PBKDF2-SHA256", iters: 12000, saltB64: salt16, hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "SHA-512", iters: 12000, saltB64: salt16, hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 9999, saltB64: salt16, hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 1000001, saltB64: salt16, hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 12000, saltB64: "!!!bad!!!", hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 12000, saltB64: b64(new Uint8Array(7).fill(1)), hashB64: hash32 }),
    JSON.stringify({ v: 1, alg: "PBKDF2-SHA256", iters: 12000, saltB64: salt16, hashB64: b64(new Uint8Array(31).fill(2)) }),
  ];

  // 6. CRC32 & Envelope
  const crcInputs = [
    new Uint8Array(0),
    enc.encode("123456789"),
    enc.encode("The quick brown fox jumps over the lazy dog"),
  ];
  const crcCases = crcInputs.map((buf) => ({
    inputHex: toHex(buf),
    crc32: crc32(buf),
    hex: crc32Hex(buf),
  }));

  const msgId = "P1G30N99";
  const payload = Uint8Array.from({ length: 2500 }, (_, i) => (i * 7 + 13) & 0xff);
  const blocks = splitMessage(payload, { chunkSize: 1000, msgId }).map((d) => d.text);
  const bodyStart = blocks[1].indexOf("\n\n") + 2;
  const firstChar = blocks[1].charAt(bodyStart);
  const tamperedBlock2 =
    blocks[1].slice(0, bodyStart) + (firstChar === "A" ? "B" : "A") + blocks[1].slice(bodyStart + 1);
  const emptyBlock = splitMessage(new Uint8Array(0), { msgId })[0].text;

  const netPayload = Uint8Array.from({ length: 16_000 }, (_, i) => (i * 23 + 7) & 0xff);
  const netLimits: NetworkBlockLimits = { maxBlocks: 8, maxBlockBytes: 4000, maxBodyBytes: 65_536 };
  const netMsgId = "NET01234";
  const netBlocks = splitMessageForNetwork(netPayload, netLimits, {
    preferredChunkSize: 1200,
    msgId: netMsgId,
  }).map((d) => d.text);

  // 7. localCrypto
  const dek = deriveLocalDek(makeFakeKeyringForDek(edSeed, dsaKp.secretKey));
  const aadScope = "msg:ts-to-rust:42";
  const plainString = "TypeScript 本地加密 -> Rust 解密验证 🔐";
  const encryptedString = encryptLocalString(dek, plainString, aadScope);

  const storageId = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const attachmentChunkSize = 1024;
  const attachmentPlain = Uint8Array.from({ length: 2600 }, (_, i) => (i * 31 + 11) & 0xff);
  const attachmentSha256 = toHex(sha256(attachmentPlain));
  const pga2TotalChunks = 3;
  const pga2Parts: Uint8Array[] = [];
  for (let idx = 0; idx < pga2TotalChunks; idx++) {
    const slice = attachmentPlain.subarray(idx * attachmentChunkSize, (idx + 1) * attachmentChunkSize);
    pga2Parts.push(encryptLocalAttachmentChunk(dek, storageId, idx, slice, pga2TotalChunks));
  }
  const pga2Frames = concatBytes(pga2Parts);
  const pga2EmptyFrame = encryptLocalAttachmentChunk(dek, storageId, 0, new Uint8Array(0), 1);

  // PGA1 frame for legacy decrypt compatibility
  const pga1Plain = enc.encode("legacy PGA1 frame produced by TypeScript for Rust decrypt test");
  const pga1Nonce = new Uint8Array(24).fill(0x6b);
  const pga1Aad = enc.encode(`pigeon-local-att-v1:${storageId}:0`);
  const pga1Ct = aeadEncrypt(dek, pga1Nonce, pga1Plain, pga1Aad);
  const pga1BodyLen = 24 + pga1Ct.length;
  const pga1Frame = new Uint8Array(8 + pga1BodyLen);
  pga1Frame.set([0x50, 0x47, 0x41, 0x31], 0);
  new DataView(pga1Frame.buffer).setUint32(4, pga1BodyLen, false);
  pga1Frame.set(pga1Nonce, 8);
  pga1Frame.set(pga1Ct, 32);

  // 8. PigeonFile v1 + PF1 container
  const senderFpr = "AA11 BB22 CC33 DD44 EE55 FF66 7788 9900 AABB CCDD";
  const conversationKey = "dm:ts-to-rust";
  const fileId = "0123456789abcdef0123456789abcdef";
  const fileKey = Uint8Array.from({ length: 32 }, (_, i) => (0x40 + i) & 0xff);
  const filePlain = Uint8Array.from({ length: 5000 }, (_, i) => (i * 13 + 3) & 0xff);
  const fileSha256 = toHex(sha256(filePlain));
  const storageIdV1 = deriveLocalStorageId(senderFpr, fileId);
  const storageIdV2 = deriveLocalStorageId(senderFpr, fileId, {
    conversationKey,
    manifestSha256: fileSha256,
  });
  const chunkSize = 2048;
  const totalChunks = 3;
  const chunks: OfflineEncryptedChunk[] = [];
  for (let idx = 0; idx < totalChunks; idx++) {
    const slice = filePlain.subarray(idx * chunkSize, (idx + 1) * chunkSize);
    const encChunk = encryptFileChunk({
      fileKey,
      fileId,
      idx,
      totalChunks,
      fileSha256,
      plaintext: slice,
    });
    chunks.push({ idx, ...encChunk });
  }
  const manifestBlocks = [blocks[0]];
  const pf1Text = buildOfflineCipherFile(manifestBlocks, chunks);
  const legacyJsonText = JSON.stringify({
    kind: "pigeon-offline-file",
    v: 1,
    manifestBlocks,
    chunks,
  });

  return {
    schemaVersion: 1,
    producer: "typescript",
    mlkem768: {
      seedHex: toHex(kemSeed),
      publicKeyB64: b64(kemKp.publicKey),
      secretKeyB64: b64(kemKp.secretKey),
      ciphertextB64: b64(kemEnc.cipherText),
      sharedSecretHex: toHex(kemEnc.sharedSecret),
    },
    x25519AndHybrid: {
      aliceSeedHex: toHex(aliceSeed),
      alicePkHex: toHex(alice.publicKey),
      bobSeedHex: toHex(bobSeed),
      bobPkHex: toHex(bob.publicKey),
      sharedSecretHex: toHex(ssX),
      hybridCombinedHex: toHex(combined),
    },
    signatures: {
      messageHex: toHex(message),
      mldsa65SeedHex: toHex(dsaSeed),
      mldsa65PkB64: b64(dsaKp.publicKey),
      mldsa65SkB64: b64(dsaKp.secretKey),
      mldsa65SigB64: b64(dsaSig),
      ed25519SeedHex: toHex(edSeed),
      ed25519PkHex: toHex(edPk),
      ed25519SigHex: toHex(edSig),
    },
    hkdfAndAead: {
      ikmHex: toHex(ikm),
      saltHex: toHex(salt),
      info,
      derivedKeyHex: toHex(dk32),
      derivedKey64Hex: toHex(dk64),
      nonceHex: toHex(nonce),
      aadHex: toHex(aad),
      plaintextHex: toHex(plaintext),
      ctWithAadHex: toHex(ctWithAad),
      ctNoAadHex: toHex(ctNoAad),
      ctEmptyWithAadHex: toHex(ctEmptyWithAad),
      ctEmptyNoAadHex: toHex(ctEmptyNoAad),
    },
    kdfWipe: {
      wipePassphrase,
      wrongPassphrase,
      wipeIters,
      wipeVerifierJson,
      primaryPassphrase,
      primaryIters,
      primaryVerifierJson,
      corruptedVerifiers,
    },
    crc32AndEnvelope: {
      crcCases,
      msgId,
      payloadHex: toHex(payload),
      chunkSize: 1000,
      blocks,
      tamperedBlock2,
      emptyBlock,
      netPayloadHex: toHex(netPayload),
      netLimits,
      netPreferredChunkSize: 1200,
      netMsgId,
      netBlocks,
    },
    localCrypto: {
      dekHex: toHex(dek),
      aadScope,
      plainString,
      encryptedString,
      storageId,
      attachmentChunkSize,
      attachmentPlainHex: toHex(attachmentPlain),
      attachmentSha256,
      pga2FramesB64: b64(pga2Frames),
      pga2TotalChunks,
      pga2EmptyFrameB64: b64(pga2EmptyFrame),
      pga1SingleFrameB64: b64(pga1Frame),
      pga1PlainHex: toHex(pga1Plain),
    },
    fileV1: {
      senderFpr,
      conversationKey,
      fileId,
      storageIdV1,
      storageIdV2,
      fileKeyHex: toHex(fileKey),
      plainHex: toHex(filePlain),
      fileSha256,
      chunkSize,
      totalChunks,
      manifestBlocks,
      chunks,
      pf1Text,
      legacyJsonText,
    },
  };
}

async function verifyGoldenVectorsInTs(v: GoldenVectors): Promise<void> {
  expect(v.schemaVersion).toBe(1);

  // 1. ML-KEM-768 deterministic seed keygen + decapsulation
  const kemKp = kemKeygen(fromHex(v.mlkem768.seedHex));
  expect(b64(kemKp.publicKey)).toBe(v.mlkem768.publicKeyB64);
  expect(b64(kemKp.secretKey)).toBe(v.mlkem768.secretKeyB64);
  const kemCt = unb64(v.mlkem768.ciphertextB64);
  const kemSs = kemDecapsulate(kemCt, kemKp.secretKey);
  expect(toHex(kemSs)).toBe(v.mlkem768.sharedSecretHex);

  // 2. X25519 + hybridCombine
  const alice = x25519Keygen(fromHex(v.x25519AndHybrid.aliceSeedHex));
  const bob = x25519Keygen(fromHex(v.x25519AndHybrid.bobSeedHex));
  expect(toHex(alice.publicKey)).toBe(v.x25519AndHybrid.alicePkHex);
  expect(toHex(bob.publicKey)).toBe(v.x25519AndHybrid.bobPkHex);
  const ssX = x25519Shared(alice.secretKey, bob.publicKey);
  expect(toHex(ssX)).toBe(v.x25519AndHybrid.sharedSecretHex);
  const combined = hybridCombine(kemSs, ssX, kemCt, kemKp.publicKey);
  expect(toHex(combined)).toBe(v.x25519AndHybrid.hybridCombinedHex);

  // 3. ML-DSA-65 + Ed25519
  const msg = fromHex(v.signatures.messageHex);
  const dsaKp = dsaKeygen(fromHex(v.signatures.mldsa65SeedHex));
  expect(b64(dsaKp.publicKey)).toBe(v.signatures.mldsa65PkB64);
  expect(b64(dsaKp.secretKey)).toBe(v.signatures.mldsa65SkB64);
  const dsaSig = unb64(v.signatures.mldsa65SigB64);
  expect(dsaVerify(dsaKp.publicKey, msg, dsaSig)).toBe(true);
  expect(dsaVerify(dsaKp.publicKey, concatBytes([msg, new Uint8Array([0x21])]), dsaSig)).toBe(false);
  const badSig = new Uint8Array(dsaSig);
  badSig[0] ^= 0x01;
  expect(dsaVerify(dsaKp.publicKey, msg, badSig)).toBe(false);

  const edSeed = fromHex(v.signatures.ed25519SeedHex);
  const edPk = ed.ed25519.getPublicKey(edSeed);
  expect(toHex(edPk)).toBe(v.signatures.ed25519PkHex);
  const edSig = fromHex(v.signatures.ed25519SigHex);
  expect(toHex(ed.ed25519.sign(msg, edSeed))).toBe(v.signatures.ed25519SigHex);
  expect(ed25519Verify(edPk, msg, edSig)).toBe(true);
  expect(ed25519Verify(edPk, concatBytes([msg, new Uint8Array([0x21])]), edSig)).toBe(false);

  // 4. HKDF-SHA256 + XChaCha20-Poly1305 AEAD
  const ikm = fromHex(v.hkdfAndAead.ikmHex);
  const salt = fromHex(v.hkdfAndAead.saltHex);
  const dk32 = deriveKey(ikm, salt, v.hkdfAndAead.info, 32);
  const dk64 = deriveKey(ikm, salt, v.hkdfAndAead.info, 64);
  expect(toHex(dk32)).toBe(v.hkdfAndAead.derivedKeyHex);
  expect(toHex(dk64)).toBe(v.hkdfAndAead.derivedKey64Hex);

  const nonce = fromHex(v.hkdfAndAead.nonceHex);
  const aad = fromHex(v.hkdfAndAead.aadHex);
  const pt = fromHex(v.hkdfAndAead.plaintextHex);
  const ctWithAad = fromHex(v.hkdfAndAead.ctWithAadHex);
  const ctNoAad = fromHex(v.hkdfAndAead.ctNoAadHex);
  const ctEmptyAad = fromHex(v.hkdfAndAead.ctEmptyWithAadHex);
  const ctEmptyNoAad = fromHex(v.hkdfAndAead.ctEmptyNoAadHex);

  expect(toHex(aeadEncrypt(dk32, nonce, pt, aad))).toBe(v.hkdfAndAead.ctWithAadHex);
  expect(toHex(aeadEncrypt(dk32, nonce, pt))).toBe(v.hkdfAndAead.ctNoAadHex);
  expect(toHex(aeadDecrypt(dk32, nonce, ctWithAad, aad))).toBe(v.hkdfAndAead.plaintextHex);
  expect(toHex(aeadDecrypt(dk32, nonce, ctNoAad))).toBe(v.hkdfAndAead.plaintextHex);
  expect(aeadDecrypt(dk32, nonce, ctEmptyAad, aad).byteLength).toBe(0);
  expect(aeadDecrypt(dk32, nonce, ctEmptyNoAad).byteLength).toBe(0);

  expect(() => aeadDecrypt(dk32, nonce, ctWithAad, new TextEncoder().encode("wrong-aad"))).toThrow();
  const flippedCt = new Uint8Array(ctWithAad);
  flippedCt[flippedCt.length - 1] ^= 0x80;
  expect(() => aeadDecrypt(dk32, nonce, flippedCt, aad)).toThrow();

  // 5. PBKDF2-SHA256 wipe & primary verifiers (structured outcomes + corrupted rejections)
  expect(inspectWipeVerifier(v.kdfWipe.wipeVerifierJson).state).toBe("valid");
  expect(await verifyWipePassphraseDetailed(v.kdfWipe.wipePassphrase, v.kdfWipe.wipeVerifierJson)).toEqual({
    status: "match",
  });
  expect(await verifyWipePassphraseDetailed(v.kdfWipe.wrongPassphrase, v.kdfWipe.wipeVerifierJson)).toEqual({
    status: "mismatch",
  });
  expect(await verifyWipePassphrase(v.kdfWipe.wipePassphrase, v.kdfWipe.wipeVerifierJson)).toBe(true);
  expect(await verifyWipePassphrase(v.kdfWipe.wrongPassphrase, v.kdfWipe.wipeVerifierJson)).toBe(false);
  expect(await verifyPrimaryPassphrase(v.kdfWipe.wipePassphrase, v.kdfWipe.wipeVerifierJson)).toBe(false);

  expect(await verifyPrimaryPassphraseDetailed(v.kdfWipe.primaryPassphrase, v.kdfWipe.primaryVerifierJson)).toEqual({
    status: "match",
  });
  expect(await verifyPrimaryPassphraseDetailed(v.kdfWipe.wrongPassphrase, v.kdfWipe.primaryVerifierJson)).toEqual({
    status: "mismatch",
  });
  expect(await verifyWipePassphrase(v.kdfWipe.primaryPassphrase, v.kdfWipe.primaryVerifierJson)).toBe(false);

  for (const bad of v.kdfWipe.corruptedVerifiers) {
    expect(inspectWipeVerifier(bad).state).toBe("corrupted");
    expect((await verifyWipePassphraseDetailed(v.kdfWipe.wipePassphrase, bad)).status).toBe("corrupted");
  }

  // 6. CRC32 & Envelope
  for (const c of v.crc32AndEnvelope.crcCases) {
    const data = fromHex(c.inputHex);
    expect(crc32(data)).toBe(c.crc32);
    expect(crc32Hex(data)).toBe(c.hex);
  }
  const envPayload = fromHex(v.crc32AndEnvelope.payloadHex);
  const tsBlocks = splitMessage(envPayload, {
    chunkSize: v.crc32AndEnvelope.chunkSize,
    msgId: v.crc32AndEnvelope.msgId,
  }).map((d) => d.text);
  expect(tsBlocks).toEqual(v.crc32AndEnvelope.blocks);

  const parsed = parseBlocks(v.crc32AndEnvelope.blocks.join("\n---noise---\n"));
  const asm = assemble(parsed.blocks);
  expect(asm.complete).toBe(true);
  expect(toHex(asm.binary!)).toBe(v.crc32AndEnvelope.payloadHex);

  const corruptParsed = parseBlocks(
    [v.crc32AndEnvelope.blocks[0], v.crc32AndEnvelope.tamperedBlock2, v.crc32AndEnvelope.blocks[2]].join("\n"),
  );
  expect(corruptParsed.blocks[1].ok).toBe(false);
  expect(corruptParsed.blocks[1].error).toBe("crc-mismatch");
  const corruptAsm = assemble(corruptParsed.blocks);
  expect(corruptAsm.complete).toBe(false);
  expect(corruptAsm.corrupt).toEqual([2]);

  expect(splitMessage(new Uint8Array(0), { msgId: v.crc32AndEnvelope.msgId })[0].text).toBe(
    v.crc32AndEnvelope.emptyBlock,
  );
  const netPayload = fromHex(v.crc32AndEnvelope.netPayloadHex);
  const tsNetBlocks = splitMessageForNetwork(netPayload, v.crc32AndEnvelope.netLimits, {
    preferredChunkSize: v.crc32AndEnvelope.netPreferredChunkSize,
    msgId: v.crc32AndEnvelope.netMsgId,
  }).map((d) => d.text);
  expect(tsNetBlocks).toEqual(v.crc32AndEnvelope.netBlocks);

  // 7. localCrypto: DEK, __PIGEON_LOCAL_V1__:, PGA2 multi-chunk & 0-byte, PGA1, tamper/truncation
  const dek = deriveLocalDek(makeFakeKeyringForDek(edSeed, dsaKp.secretKey));
  expect(toHex(dek)).toBe(v.localCrypto.dekHex);

  expect(
    decryptLocalString(dek, v.localCrypto.encryptedString, v.localCrypto.aadScope, {
      allowLegacyPlaintext: false,
    }),
  ).toBe(v.localCrypto.plainString);
  expect(() =>
    decryptLocalString(dek, v.localCrypto.encryptedString, "wrong:scope", { allowLegacyPlaintext: false }),
  ).toThrow();

  const pga2Frames = unb64(v.localCrypto.pga2FramesB64);
  const collected: Uint8Array[] = [];
  const totalPlain = await streamDecryptLocalAttachment(
    v.localCrypto.storageId,
    dek,
    async (offset, length) => {
      const slice = pga2Frames.subarray(offset, Math.min(pga2Frames.byteLength, offset + length));
      return { bytes: slice, totalSize: pga2Frames.byteLength, eof: offset + slice.byteLength >= pga2Frames.byteLength };
    },
    (plain) => {
      collected.push(new Uint8Array(plain));
    },
    {
      format: "pga2",
      requireEncrypted: true,
      expectedPlainSize: fromHex(v.localCrypto.attachmentPlainHex).byteLength,
      expectedSha256: v.localCrypto.attachmentSha256,
      expectedTotalChunks: v.localCrypto.pga2TotalChunks,
    },
  );
  expect(totalPlain).toBe(fromHex(v.localCrypto.attachmentPlainHex).byteLength);
  expect(toHex(concatBytes(collected))).toBe(v.localCrypto.attachmentPlainHex);

  // Tamper / truncation / trailing-garbage / magic-corruption rejection on PGA2
  const badPga2Variants: Uint8Array[] = [
    pga2Frames.subarray(0, pga2Frames.byteLength - 10),
    concatBytes([pga2Frames, new TextEncoder().encode("EXTRA")]),
    (() => {
      const m = new Uint8Array(pga2Frames);
      m.set([0x58, 0x58, 0x58, 0x58], 0);
      return m;
    })(),
    (() => {
      const f = new Uint8Array(pga2Frames);
      f[25] ^= 0x01;
      return f;
    })(),
  ];
  for (const badBytes of badPga2Variants) {
    await expect(
      streamDecryptLocalAttachment(
        v.localCrypto.storageId,
        dek,
        async (offset, length) => {
          const slice = badBytes.subarray(offset, Math.min(badBytes.byteLength, offset + length));
          return {
            bytes: slice,
            totalSize: badBytes.byteLength,
            eof: offset + slice.byteLength >= badBytes.byteLength,
          };
        },
        () => {},
        { format: "pga2", requireEncrypted: true },
      ),
    ).rejects.toThrow();
  }

  // 0-byte PGA2 final frame (57 bytes)
  const emptyFrame = unb64(v.localCrypto.pga2EmptyFrameB64);
  expect(emptyFrame.byteLength).toBe(57);
  const emptyMeta = decryptLocalAttachmentChunkDetailed(dek, v.localCrypto.storageId, 0, emptyFrame, {
    requireEncrypted: true,
    expectedTotalChunks: 1,
  });
  expect(emptyMeta.format).toBe("pga2");
  expect(emptyMeta.isFinal).toBe(true);
  expect(emptyMeta.totalChunks).toBe(1);
  expect(emptyMeta.plain.byteLength).toBe(0);

  // PGA1 single-frame compatibility
  const pga1Frame = unb64(v.localCrypto.pga1SingleFrameB64);
  const pga1Meta = decryptLocalAttachmentChunkDetailed(dek, v.localCrypto.storageId, 0, pga1Frame, {
    requireEncrypted: true,
  });
  expect(pga1Meta.format).toBe("pga1");
  expect(toHex(pga1Meta.plain)).toBe(v.localCrypto.pga1PlainHex);

  // 8. PigeonFile v1 chunk AEAD + PF1 streaming & legacy container
  expect(deriveLocalStorageId(v.fileV1.senderFpr, v.fileV1.fileId)).toBe(v.fileV1.storageIdV1);
  expect(
    deriveLocalStorageId(v.fileV1.senderFpr, v.fileV1.fileId, {
      conversationKey: v.fileV1.conversationKey,
      manifestSha256: v.fileV1.fileSha256,
    }),
  ).toBe(v.fileV1.storageIdV2);

  expect(buildOfflineCipherFile(v.fileV1.manifestBlocks, v.fileV1.chunks)).toBe(v.fileV1.pf1Text);
  const parsedPf1 = parseOfflineCipherFile(v.fileV1.pf1Text);
  expect(parsedPf1.manifestBlocks).toEqual(v.fileV1.manifestBlocks);
  expect(parsedPf1.chunks).toEqual(v.fileV1.chunks);

  const parsedLegacy = parseOfflineCipherFile(v.fileV1.legacyJsonText);
  expect(parsedLegacy.manifestBlocks).toEqual(v.fileV1.manifestBlocks);
  expect(parsedLegacy.chunks).toEqual(v.fileV1.chunks);

  const fileKey = fromHex(v.fileV1.fileKeyHex);
  const streamedParts: Uint8Array[] = [];
  let streamedManifest: string[] = [];
  const res = await streamParseOfflineCipherFile(new Blob([v.fileV1.pf1Text]), {
    onHeader: async (mb) => {
      streamedManifest = mb;
    },
    onChunk: async (c) => {
      streamedParts.push(
        decryptFileChunk({
          fileKey,
          fileId: v.fileV1.fileId,
          idx: c.idx,
          totalChunks: v.fileV1.totalChunks,
          fileSha256: v.fileV1.fileSha256,
          nonceB64: c.nonceB64,
          ctB64: c.ctB64,
        }),
      );
    },
  });
  expect(res.chunkCount).toBe(v.fileV1.totalChunks);
  expect(streamedManifest).toEqual(v.fileV1.manifestBlocks);
  expect(toHex(concatBytes(streamedParts))).toBe(v.fileV1.plainHex);

  // Tamper rejection
  expect(() =>
    decryptFileChunk({
      fileKey,
      fileId: v.fileV1.fileId,
      idx: 1,
      totalChunks: v.fileV1.totalChunks,
      fileSha256: v.fileV1.fileSha256,
      nonceB64: v.fileV1.chunks[0].nonceB64,
      ctB64: v.fileV1.chunks[0].ctB64,
    }),
  ).toThrow();
  expect(() => parseOfflineCipherFile(v.fileV1.pf1Text.slice(0, -15))).toThrow();
}

describe("pigeon-core <-> TypeScript bidirectional golden-vector interop", () => {
  it("validates TypeScript golden vectors (TS -> Rust fixture parity)", async () => {
    const proc = (
      globalThis as unknown as {
        process?: { env?: Record<string, string | undefined>; cwd?: () => string };
      }
    ).process;
    if (proc?.env?.REGENERATE_TS_VECTORS === "1" && typeof proc.cwd === "function") {
      const fsSpec: string = "node:fs";
      const pathSpec: string = "node:path";
      const fsMod = (await import(/* @vite-ignore */ fsSpec)) as {
        mkdirSync: (p: string, opts: { recursive: boolean }) => void;
        writeFileSync: (p: string, data: string, enc: string) => void;
      };
      const pathMod = (await import(/* @vite-ignore */ pathSpec)) as {
        resolve: (...parts: string[]) => string;
        join: (...parts: string[]) => string;
      };
      const fixturesDir = pathMod.resolve(proc.cwd(), "pigeon-core/fixtures");
      fsMod.mkdirSync(fixturesDir, { recursive: true });
      const generated = await generateTsGoldenVectors();
      fsMod.writeFileSync(
        pathMod.join(fixturesDir, "ts_golden_vectors.json"),
        JSON.stringify(generated, null, 2) + "\n",
        "utf8",
      );
      await verifyGoldenVectorsInTs(generated);
      return;
    }

    expect(TS_GOLDEN_VECTORS.producer).toBe("typescript");
    await verifyGoldenVectorsInTs(TS_GOLDEN_VECTORS);

    // Also verify fresh live generation matches all deterministic invariants
    const fresh = await generateTsGoldenVectors();
    await verifyGoldenVectorsInTs(fresh);
  });

  it("validates Rust-generated golden vectors in TypeScript (Rust -> TS parity)", async () => {
    expect(RUST_GOLDEN_VECTORS.producer).toBe("rust");
    await verifyGoldenVectorsInTs(RUST_GOLDEN_VECTORS);
  });

  it("matches Rust conformance on P1-01, P1-02, P1-03, P2-01, P2-02, and P2-03 boundary contracts", async () => {
    // P1-03: Unified Pigeon Ed25519 Strict Profile adversarial conformance vectors
    // (exact same vectors verified in pigeon-core/tests/interop_vectors.rs)
    const msg = fromHex("656432353531392d636f6e666f726d616e63652d766563746f722d7631");
    const pk = fromHex("2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12");
    const validSig = fromHex(
      "68ec4f492d5e8456455098dd6f5380d1f8366f8f81928c80d2b8ab5a0a45dda135283f6112dcd1b3505ecd5deb7862f0a870f5e4515d22adae7abb78aa0c810c",
    );
    const smallAPk = fromHex("0100000000000000000000000000000000000000000000000000000000000000");
    const smallASig = fromHex(
      "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    );
    const smallRSig = fromHex(
      "0100000000000000000000000000000000000000000000000000000000000000c77d3904ee8ef4891fd15ae29c30aa2d16aab57f05b6469c88b40b5d068eae0c",
    );
    const torsionRSig = fromHex(
      "d63c01223147541df4e170763e9e2788a8bf5971f52a93c5829dbe6f5ff6bba94f0197ba7711adb55734e20295af5d052ab6b0e24d850a47b5ee47ed27469d08",
    );
    const nonCanonPk = fromHex("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    const nonCanonSSig = fromHex(
      "68ec4f492d5e8456455098dd6f5380d1f8366f8f81928c80d2b8ab5a0a45dda122fc34be2c3fe40b27fbc400ca724105a970f5e4515d22adae7abb78aa0c811c",
    );

    // Prove smallRSig and torsionRSig really DO fool permissive/cofactored noble options
    expect(ed.ed25519.verify(smallRSig, msg, pk, { zip215: false })).toBe(true);
    expect(ed.ed25519.verify(torsionRSig, msg, pk, { zip215: false })).toBe(true);

    // Unified Pigeon Ed25519 Strict Profile rejects all 5 edge cases identically to Rust
    expect(ed25519Verify(pk, msg, validSig)).toBe(true);
    expect(ed25519Verify(smallAPk, msg, smallASig)).toBe(false);
    expect(ed25519Verify(pk, msg, smallRSig)).toBe(false);
    expect(ed25519Verify(pk, msg, torsionRSig)).toBe(false);
    expect(ed25519Verify(nonCanonPk, msg, validSig)).toBe(false);
    expect(ed25519Verify(pk, msg, nonCanonSSig)).toBe(false);
    expect(ed25519Verify(pk.subarray(0, 31), msg, validSig)).toBe(false);
    expect(ed25519Verify(pk, msg, validSig.subarray(0, 63))).toBe(false);

    // P1-01: Unified serialized-record boundary policy
    const salt16 = b64(new Uint8Array(16).fill(0x11));
    const hash32 = b64(new Uint8Array(32).fill(0x22));
    expect(
      inspectWipeVerifier(
        `{"v":1,"alg":"PBKDF2-SHA256","iters":310000.0,"saltB64":"${salt16}","hashB64":"${hash32}"}`,
      ).state,
    ).toBe("valid");
    expect(
      inspectWipeVerifier(
        `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${salt16.replace(/=+$/, "")}","hashB64":"${hash32}"}`,
      ).state,
    ).toBe("corrupted");
    expect(
      inspectWipeVerifier(
        `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${salt16.slice(0, 8)}\\n${salt16.slice(8)}","hashB64":"${hash32}"}`,
      ).state,
    ).toBe("corrupted");
    const multibyte = `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${salt16}","hashB64":"${hash32}","pad":"${"密".repeat(1500)}"}`;
    expect(multibyte.length).toBeLessThan(4096);
    expect(new TextEncoder().encode(multibyte).byteLength).toBeGreaterThan(4096);
    expect(inspectWipeVerifier(multibyte).state).toBe("corrupted");

    // P1-02 / NEW-P1-01 / NEW-P2-02: Unified PF1 vs Legacy classification & exact byte-based line limits
    // across BOTH parseOfflineCipherFile(string) AND streamParseOfflineCipherFile(Blob)
    const checkTsContainer = async (
      raw: string,
      expectedManifest: string[] | null,
      expectedChunks: OfflineEncryptedChunk[] | null,
      checkStringParser = true,
    ) => {
      if (expectedManifest && expectedChunks) {
        if (checkStringParser) {
          const parsedStr = parseOfflineCipherFile(raw);
          expect(parsedStr.manifestBlocks).toEqual(expectedManifest);
          expect(parsedStr.chunks).toEqual(expectedChunks);
        }
        let blobManifest: string[] = [];
        const blobChunks: OfflineEncryptedChunk[] = [];
        const res = await streamParseOfflineCipherFile(new Blob([raw]), {
          onHeader: async (mb) => {
            blobManifest = mb;
          },
          onChunk: async (c) => {
            blobChunks.push(c);
          },
        });
        expect(res.chunkCount).toBe(expectedChunks.length);
        expect(blobManifest).toEqual(expectedManifest);
        expect(blobChunks).toEqual(expectedChunks);
      } else {
        if (checkStringParser) {
          expect(() => parseOfflineCipherFile(raw)).toThrow();
        }
        await expect(
          streamParseOfflineCipherFile(new Blob([raw]), {
            onHeader: async () => {},
            onChunk: async () => {},
          }),
        ).rejects.toThrow();
      }
    };

    const fileId = "0123456789abcdef0123456789abcdef";
    const fileKey = new Uint8Array(32).fill(0x42);
    const sha = "a".repeat(64);
    const rawChunk = new Uint8Array(FILE_CHUNK_SIZE).fill(0x5a);
    const legacy17: OfflineEncryptedChunk[] = [];
    for (let idx = 0; idx < 17; idx++) {
      legacy17.push({
        idx,
        ...encryptFileChunk({ fileKey, fileId, idx, totalChunks: 17, fileSha256: sha, plaintext: rawChunk }),
      });
    }
    const legacy15 = legacy17.slice(0, 15);
    const legacy15Json = JSON.stringify(legacy15);
    const legacy17Json = JSON.stringify(legacy17);

    // Compact legacy 15 & 17 chunks, normal + late "kind" + extra descriptive field with PF1 marker + pretty-printed
    const compact15 = `{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L15"],"chunks":${legacy15Json}}`;
    expect(compact15.length).toBeLessThan(MAX_OFFLINE_STREAM_LINE_BYTES);
    await checkTsContainer(compact15, ["L15"], legacy15);
    await checkTsContainer(
      `{"manifestBlocks":["L15-LATE"],"chunks":${legacy15Json},"v":1,"kind":"pigeon-offline-file"}`,
      ["L15-LATE"],
      legacy15,
    );

    const compact17 = `{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L17"],"chunks":${legacy17Json}}`;
    expect(compact17.length).toBeGreaterThan(MAX_OFFLINE_STREAM_LINE_BYTES);
    await checkTsContainer(compact17, ["L17"], legacy17);
    await checkTsContainer(
      `{"manifestBlocks":["L17-LATE"],"chunks":${legacy17Json},"v":1,"kind":"pigeon-offline-file"}`,
      ["L17-LATE"],
      legacy17,
    );
    await checkTsContainer(
      `{"note":"\\"pigeon-offline-stream\\"","kind":"pigeon-offline-file","v":1,"manifestBlocks":["L17-EXTRA"],"chunks":${legacy17Json}}`,
      ["L17-EXTRA"],
      legacy17,
    );

    const oneChunk: OfflineEncryptedChunk[] = [{ idx: 0, nonceB64: "AA==", ctB64: "BB==" }];
    await checkTsContainer(
      '{\n  "note": "\\"pigeon-offline-stream\\"",\n  "kind": "pigeon-offline-file",\n  "v": 1,\n  "manifestBlocks": ["PRETTY"],\n  "chunks": [{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]\n}\n',
      ["PRETTY"],
      oneChunk,
    );

    // Legacy exact 32 MiB (accept) vs 32 MiB + 1 (reject)
    const base32 =
      '{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L32M"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]';
    await checkTsContainer(
      base32 + " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.length - 1) + "}",
      ["L32M"],
      oneChunk,
    );
    await checkTsContainer(
      base32 + " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.length) + "}",
      null,
      null,
    );

    // PF1 with late "kind" (>4096), Unicode-escaped "kind", and 5,000 leading spaces on small AND >32 MiB files
    const bigBlock = "Z".repeat(7400);
    await checkTsContainer(
      `{"manifestBlocks":["${bigBlock}"],"v":1,"kind":"pigeon-offline-stream"}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n`,
      [bigBlock],
      oneChunk,
    );
    await checkTsContainer(
      '{"kind":"\\u0070igeon-offline-stream","v":1,"manifestBlocks":["ESC"]}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n',
      ["ESC"],
      oneChunk,
    );
    await checkTsContainer(
      `${" ".repeat(5000)}{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["SP-S"]}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n`,
      ["SP-S"],
      oneChunk,
    );

    // Large (>32 MiB, 129-chunk) PF1 with late "kind" and with 5,000 leading spaces
    const chunks129: OfflineEncryptedChunk[] = [];
    const lines129: string[] = [];
    for (let idx = 0; idx < 129; idx++) {
      const c: OfflineEncryptedChunk = { idx, nonceB64: legacy17[0].nonceB64, ctB64: legacy17[0].ctB64 };
      chunks129.push(c);
      lines129.push(formatOfflineStreamChunk(c));
    }
    const body129 = lines129.join("");
    expect(body129.length).toBeGreaterThan(MAX_LEGACY_OFFLINE_JSON_BYTES);
    await checkTsContainer(
      `{"manifestBlocks":["${bigBlock}"],"v":1,"kind":"pigeon-offline-stream"}\n${body129}`,
      [bigBlock],
      chunks129,
    );
    await checkTsContainer(
      `${" ".repeat(5000)}{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["SP-L"]}\n${body129}`,
      ["SP-L"],
      chunks129,
    );

    // Exact M = 4,194,304 vs M + 1 = 4,194,305 bytes on header, middle, and final lines (LF, CRLF, EOF, trailing space)
    const M = MAX_OFFLINE_STREAM_LINE_BYTES;
    const mkHdr = (n: number) => {
      const p = '{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]';
      return p + " ".repeat(n - p.length - 1) + "}";
    };
    const mkChk = (idx: number, n: number) => {
      const p = `{"idx":${idx},"nonceB64":"AA==","ctB64":"BB=="`;
      return p + " ".repeat(n - p.length - 1) + "}";
    };
    const hdrS = '{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}';
    const c0S = '{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}';
    const c1S = '{"idx":1,"nonceB64":"AA==","ctB64":"BB=="}';
    const twoChunks: OfflineEncryptedChunk[] = [
      { idx: 0, nonceB64: "AA==", ctB64: "BB==" },
      { idx: 1, nonceB64: "AA==", ctB64: "BB==" },
    ];
    for (const eol of ["\n", "\r\n"]) {
      await checkTsContainer(`${mkHdr(M - 1)}${eol}${c0S}${eol}`, ["B1"], oneChunk);
      await checkTsContainer(`${mkHdr(M)}${eol}${c0S}${eol}`, ["B1"], oneChunk);
      await checkTsContainer(`${mkHdr(M + 1)}${eol}${c0S}${eol}`, null, null);
      await checkTsContainer(`${hdrS}${eol}${mkChk(0, M)}${eol}${c1S}${eol}`, ["B1"], twoChunks);
      await checkTsContainer(`${hdrS}${eol}${mkChk(0, M + 1)}${eol}${c1S}${eol}`, null, null);
      await checkTsContainer(`${hdrS}${eol}${c0S}${eol}${mkChk(1, M)}${eol}`, ["B1"], twoChunks);
      await checkTsContainer(`${hdrS}${eol}${c0S}${eol}${mkChk(1, M + 1)}${eol}`, null, null);
      await checkTsContainer(`${hdrS}${eol}${c0S}${eol}${mkChk(1, M)} ${eol}`, null, null);
    }
    // Final line without trailing newline (EOF) + trailing space / lone CR before EOF
    await checkTsContainer(`${hdrS}\n${c0S}\n${mkChk(1, M)}`, ["B1"], twoChunks);
    await checkTsContainer(`${hdrS}\n${c0S}\n${mkChk(1, M + 1)}`, null, null);
    await checkTsContainer(`${hdrS}\n${c0S}\n${mkChk(1, M)} `, null, null);
    await checkTsContainer(`${hdrS}\n${c0S}\n${mkChk(1, M)}\r`, null, null);

    // Also test CRLF split exactly across the 256 KiB BlobLineReader slice boundary
    // (header + "\n" = 63 bytes; align chunk 0 so its "\r" lands on byte 256*1024 - 1 and "\n" on 256*1024)
    const sliceBoundaryPrefix = `${hdrS}\n`;
    const alignedTargetLen = 256 * 1024 - sliceBoundaryPrefix.length - 1;
    await checkTsContainer(`${sliceBoundaryPrefix}${mkChk(0, alignedTargetLen)}\r\n${c1S}\n`, ["B1"], twoChunks);

    // R3-P2-02: Unified integral JSON spellings ("v":1.0, "v":1e0, "idx":0.0 vs fractional/negative)
    //           and single file-initial UTF-8 BOM policy (without altering raw UTF-8 byte limits)
    for (const pf1Ok of [
      '{"kind":"pigeon-offline-stream","v":1.0,"manifestBlocks":["B1"]}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n',
      '{"kind":"pigeon-offline-stream","v":1e0,"manifestBlocks":["B1"]}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n',
      '{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}\n{"idx":0.0,"nonceB64":"AA==","ctB64":"BB=="}\n',
    ]) {
      await checkTsContainer(pf1Ok, ["B1"], oneChunk);
    }
    for (const legacyOk of [
      '{"kind":"pigeon-offline-file","v":1.0,"manifestBlocks":["B1"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]}',
      '{"kind":"pigeon-offline-file","v":1e0,"manifestBlocks":["B1"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]}',
      '{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[{"idx":0.0,"nonceB64":"AA==","ctB64":"BB=="}]}',
    ]) {
      await checkTsContainer(legacyOk, ["B1"], oneChunk);
    }
    for (const badNum of [
      '{"kind":"pigeon-offline-stream","v":1.5,"manifestBlocks":["B1"]}\n{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}\n',
      '{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}\n{"idx":0.5,"nonceB64":"AA==","ctB64":"BB=="}\n',
      '{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}\n{"idx":-1,"nonceB64":"AA==","ctB64":"BB=="}\n',
      '{"kind":"pigeon-offline-file","v":1.5,"manifestBlocks":["B1"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]}',
      '{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[{"idx":0.5,"nonceB64":"AA==","ctB64":"BB=="}]}',
      '{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[{"idx":-1,"nonceB64":"AA==","ctB64":"BB=="}]}',
    ]) {
      await checkTsContainer(badNum, null, null);
    }

    // Single file-initial UTF-8 BOM accepted on PF1 and legacy, with its 3 raw bytes counting toward 4 MiB / 32 MiB caps
    await checkTsContainer(`\uFEFF${hdrS}\n${c0S}\n`, ["B1"], oneChunk);
    await checkTsContainer(
      '\uFEFF{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]}',
      ["B1"],
      oneChunk,
    );
    await checkTsContainer(`\uFEFF${mkHdr(M - 3)}\n${c0S}\n`, ["B1"], oneChunk);
    await checkTsContainer(`\uFEFF${mkHdr(M - 2)}\n${c0S}\n`, null, null);
    await checkTsContainer(
      `\uFEFF${base32}${" ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.length - 4)}}`,
      ["L32M"],
      oneChunk,
    );
    await checkTsContainer(
      `\uFEFF${base32}${" ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.length - 3)}}`,
      null,
      null,
    );
    // Double leading BOM, mid-file chunk-line BOM, and BOM after leading space/blank line all rejected
    for (const badBom of [
      `\uFEFF\uFEFF${hdrS}\n${c0S}\n`,
      '\uFEFF\uFEFF{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]}',
      `${hdrS}\n\uFEFF${c0S}\n`,
      ` \uFEFF${hdrS}\n${c0S}\n`,
      `\n\uFEFF${hdrS}\n${c0S}\n`,
    ]) {
      await checkTsContainer(badBom, null, null);
    }

    // R4-P2-01: Binary64 adjacent-fraction parity matching Rust serde_json `float_roundtrip`
    for (const adjBad of ["0.9999999999999999", "0.9999999999999998", "1.0000000000000002"]) {
      await checkTsContainer(
        `{"kind":"pigeon-offline-stream","v":${adjBad},"manifestBlocks":["B1"]}\n${c0S}\n`,
        null,
        null,
      );
      await checkTsContainer(
        `${hdrS}\n${c0S}\n{"idx":${adjBad},"nonceB64":"AA==","ctB64":"BB=="}\n`,
        null,
        null,
      );
      await checkTsContainer(
        `{"kind":"pigeon-offline-file","v":${adjBad},"manifestBlocks":["B1"],"chunks":[${c0S}]}`,
        null,
        null,
      );
      await checkTsContainer(
        `{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[${c0S},{"idx":${adjBad},"nonceB64":"AA==","ctB64":"BB=="}]}`,
        null,
        null,
      );
      expect(
        inspectWipeVerifier(
          `{"v":${adjBad},"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${salt16}","hashB64":"${hash32}"}`,
        ).state,
      ).toBe("corrupted");
    }
    await checkTsContainer(
      `{"kind":"pigeon-offline-stream","v":1.0000000000000000,"manifestBlocks":["B1"]}\n${c0S}\n`,
      ["B1"],
      oneChunk,
    );
    await checkTsContainer(
      `${hdrS}\n${c0S}\n{"idx":1.0000000000000000,"nonceB64":"AA==","ctB64":"BB=="}\n`,
      ["B1"],
      twoChunks,
    );
    await checkTsContainer(
      `{"kind":"pigeon-offline-file","v":1.0000000000000000,"manifestBlocks":["B1"],"chunks":[${c0S}]}`,
      ["B1"],
      oneChunk,
    );
    await checkTsContainer(
      `{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["B1"],"chunks":[${c0S},{"idx":1.0000000000000000,"nonceB64":"AA==","ctB64":"BB=="}]}`,
      ["B1"],
      twoChunks,
    );
    expect(
      inspectWipeVerifier(
        `{"v":1.0000000000000000,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${salt16}","hashB64":"${hash32}"}`,
      ).state,
    ).toBe("valid");

    // P2-01: Tight 160-byte per-block envelope limit rejected identically to Rust
    const tight: NetworkBlockLimits = { maxBlocks: 8, maxBlockBytes: 160 };
    expect(() =>
      splitMessageForNetwork(new Uint8Array(64).fill(0x55), tight, { preferredChunkSize: 64, msgId: "TIGHT001" }),
    ).toThrow();
    expect(() =>
      splitMessageForNetwork(new Uint8Array(128).fill(0x55), tight, { preferredChunkSize: 64, msgId: "TIGHT001" }),
    ).toThrow();

    // P2-02: HKDF output length boundaries (0, 1, 8160, 8161)
    const enc = new TextEncoder();
    expect(() => deriveKey(enc.encode("ikm"), new Uint8Array(0), "info", 0)).toThrow();
    expect(deriveKey(enc.encode("ikm"), new Uint8Array(0), "info", 1).byteLength).toBe(1);
    expect(deriveKey(enc.encode("ikm"), new Uint8Array(0), "info", HKDF_MAX_OUTPUT_LEN).byteLength).toBe(
      HKDF_MAX_OUTPUT_LEN,
    );
    expect(() => deriveKey(enc.encode("ikm"), new Uint8Array(0), "info", HKDF_MAX_OUTPUT_LEN + 1)).toThrow();

    // P2-03: Leading UTF-8 BOM preserved verbatim & invalid UTF-8 rejected
    const dek = deriveLocalDek(makeFakeKeyringForDek(new Uint8Array(32).fill(0x77), new Uint8Array(4032).fill(0x88)));
    const bomPlain = "\uFEFFhello 密鸽";
    const bomCt = encryptLocalString(dek, bomPlain, "bom:test");
    const bomDec = decryptLocalString(dek, bomCt, "bom:test", { allowLegacyPlaintext: false });
    expect(bomDec).toBe(bomPlain);
    expect(bomDec.length).toBe(9);

    const nonce = new Uint8Array(24).fill(0x33);
    const badCt = aeadEncrypt(dek, nonce, new Uint8Array([0xff, 0xfe, 0xfd]), enc.encode("pigeon-local-str-v1:bom:bad"));
    const packed = concatBytes([nonce, badCt]);
    const badStored = LOCAL_ENC_PREFIX + b64(packed);
    expect(() => decryptLocalString(dek, badStored, "bom:bad", { allowLegacyPlaintext: false })).toThrow(
      LocalAttachmentIntegrityError,
    );
  });
});
