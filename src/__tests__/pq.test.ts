import { describe, expect, it } from "vitest";
import {
  hybridCombine,
  kemDecapsulate,
  kemEncapsulate,
  kemKeygen,
  dsaKeygen,
  dsaSign,
  dsaVerify,
  x25519Keygen,
  x25519Shared,
  aeadEncrypt,
  aeadDecrypt,
  deriveKey,
} from "../lib/pq";

describe("ML-KEM-768", () => {
  it("封装/解封装往返", () => {
    const kp = kemKeygen();
    const { cipherText, sharedSecret } = kemEncapsulate(kp.publicKey);
    const ss2 = kemDecapsulate(cipherText, kp.secretKey);
    expect(ss2).toEqual(sharedSecret);
    expect(kp.publicKey.length).toBe(1184);
    expect(cipherText.length).toBe(1088);
  });

  it("错误私钥解封装得到不同秘密（隐式拒绝）", () => {
    const kp = kemKeygen();
    const other = kemKeygen();
    const { cipherText, sharedSecret } = kemEncapsulate(kp.publicKey);
    const ssBad = kemDecapsulate(cipherText, other.secretKey);
    expect(ssBad).not.toEqual(sharedSecret);
  });
});

describe("混合组合器", () => {
  it("确定性且输入敏感", () => {
    const kem = kemKeygen();
    const enc = kemEncapsulate(kem.publicKey);
    const x = x25519Keygen();
    const peer = x25519Keygen();
    const ssX = x25519Shared(x.secretKey, peer.publicKey);
    const k1 = hybridCombine(enc.sharedSecret, ssX, enc.cipherText, kem.publicKey);
    const k2 = hybridCombine(enc.sharedSecret, ssX, enc.cipherText, kem.publicKey);
    expect(k1).toEqual(k2);
    expect(k1.length).toBe(32);
    const enc2 = kemEncapsulate(kem.publicKey);
    const k3 = hybridCombine(enc2.sharedSecret, ssX, enc2.cipherText, kem.publicKey);
    expect(k3).not.toEqual(k1);
  });
});

describe("ML-DSA-65", () => {
  it("签名/验证与篡改检出", () => {
    const kp = dsaKeygen();
    const msg = new TextEncoder().encode("抗量子签名测试");
    const sig = dsaSign(kp.secretKey, msg);
    expect(dsaVerify(kp.publicKey, msg, sig)).toBe(true);
    const tampered = new TextEncoder().encode("抗量子签名测试!");
    expect(dsaVerify(kp.publicKey, tampered, sig)).toBe(false);
    expect(sig.length).toBeGreaterThan(2000);
  });
});

describe("X25519 + AEAD", () => {
  it("DH 往返与认证加密", () => {
    const a = x25519Keygen();
    const b = x25519Keygen();
    const ssA = x25519Shared(a.secretKey, b.publicKey);
    const ssB = x25519Shared(b.secretKey, a.publicKey);
    expect(ssA).toEqual(ssB);
    const nonce = new Uint8Array(24).fill(7);
    const key = deriveKey(ssA, new Uint8Array(8), "test", 32);
    const ct = aeadEncrypt(key, nonce, new TextEncoder().encode("hello"), new Uint8Array(4).fill(1));
    expect(aeadDecrypt(key, nonce, ct, new Uint8Array(4).fill(1))).toEqual(new TextEncoder().encode("hello"));
    expect(() => aeadDecrypt(key, nonce, ct, new Uint8Array(4).fill(2))).toThrow();
  });
});
