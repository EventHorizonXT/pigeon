import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as pgp from "../lib/pgp";
import { splitMessage, parseBlocks, assemble } from "../lib/envelope";

// openpgp.js 密钥生成较慢，放宽超时
describe("PGP 服务（ECC）", () => {
  let alice: { publicKey: string; privateKey: string; fingerprint: string };
  let bob: { publicKey: string; privateKey: string; fingerprint: string };

  beforeEach(async () => {
    alice = await pgp.generateIdentity({ name: "Alice", email: "a@x.com", passphrase: "", curve: "curve25519" });
    bob = await pgp.generateIdentity({ name: "Bob", email: "b@x.com", passphrase: "bob-pass", curve: "curve25519" });
  }, 60000);

  afterEach(() => pgp.lockIdentity());

  it("Ed25519+X25519 密钥生成与指纹", async () => {
    expect(alice.fingerprint).toMatch(/^[0-9a-f]{40}$/);
    const info = await pgp.inspectPublicKey(alice.publicKey);
    expect(info.fingerprint).toBe(alice.fingerprint);
    expect(info.name).toBe("Alice");
  }, 60000);

  it("P-256 也可生成", async () => {
    const p = await pgp.generateIdentity({ name: "P", email: "p@x.com", curve: "p256" });
    expect(p.fingerprint).toMatch(/^[0-9a-f]{40}$/);
  }, 60000);

  it("加密+签名 → 解密+验签 roundtrip（无口令）", async () => {
    await pgp.unlockIdentity(alice.privateKey, "");
    const ct = await pgp.encryptFor("你好，密鸽！", bob.publicKey);
    pgp.lockIdentity();
    await pgp.unlockIdentity(bob.privateKey, "bob-pass");
    const r = await pgp.decryptFrom(ct, alice.publicKey);
    expect(r.text).toBe("你好，密鸽！");
    expect(r.signatureOk).toBe(true);
  }, 60000);

  it("错误口令解锁失败", async () => {
    await expect(pgp.unlockIdentity(bob.privateKey, "wrong")).rejects.toThrow("口令错误");
  }, 60000);

  it("受口令保护的私钥导入验证", async () => {
    const imp = await pgp.importIdentity(bob.privateKey, "bob-pass");
    expect(imp.fingerprint).toBe(bob.fingerprint);
    expect(imp.hasPassphrase).toBe(true);
    await expect(pgp.importIdentity(bob.privateKey, "nope")).rejects.toThrow("口令错误");
  }, 60000);

  it("修改口令后可用新口令解锁", async () => {
    const re = await pgp.changePassphrase(bob.privateKey, "bob-pass", "new-pass");
    const imp = await pgp.importIdentity(re, "new-pass");
    expect(imp.fingerprint).toBe(bob.fingerprint);
    await expect(pgp.importIdentity(re, "bob-pass")).rejects.toThrow();
  }, 60000);

  it("验签失败可检出（C 冒充 A 签名）", async () => {
    const carol = await pgp.generateIdentity({ name: "Carol", email: "c@x.com" });
    await pgp.unlockIdentity(carol.privateKey, "");
    const ct = await pgp.encryptFor("假消息", bob.publicKey);
    pgp.lockIdentity();
    await pgp.unlockIdentity(bob.privateKey, "bob-pass");
    const r = await pgp.decryptFrom(ct, alice.publicKey);
    expect(r.signatureOk).toBe(false);
  }, 60000);

  it("端到端可靠传输全流程：分块 → 粘贴 → 重组 → 解密", async () => {
    await pgp.unlockIdentity(bob.privateKey, "bob-pass");
    const plaintext = "【机密】会议改到周四下午三点，请准时。".repeat(20);
    const binary = await pgp.encryptFor(plaintext, alice.publicKey);
    const texts = splitMessage(binary, { chunkSize: 800 }).map((b) => b.text);
    pgp.lockIdentity();
    await pgp.unlockIdentity(alice.privateKey, "");
    // 模拟不可靠信道：乱序 + 前两轮缺块
    const all = parseBlocks([...texts].reverse().join("\n\n")).blocks;
    const firstTry = all.filter((b) => b.index !== 2);
    let asm = assemble(firstTry);
    expect(asm.complete).toBe(false);
    expect(asm.missing).toEqual([2]);
    asm = assemble(all);
    expect(asm.complete).toBe(true);
    const r = await pgp.decryptFrom(asm.binary!, bob.publicKey);
    expect(r.text).toBe(plaintext);
    expect(r.signatureOk).toBe(true);
  }, 60000);

  it("安全码：双方一致、顺序无关、不同密钥不同", async () => {
    const ab = await pgp.safetyNumber(alice.fingerprint, bob.fingerprint);
    const ba = await pgp.safetyNumber(bob.fingerprint, alice.fingerprint);
    expect(ab).toBe(ba);
    expect(ab).toMatch(/^(\d{5} ){11}\d{5}$/);
    const other = await pgp.generateIdentity({ name: "X", email: "x@x.com" });
    const ax = await pgp.safetyNumber(alice.fingerprint, other.fingerprint);
    expect(ax).not.toBe(ab);
  }, 60000);
});
