import { describe, expect, it } from "vitest";
import {
  createWipeVerifier,
  parseFailedUnlockCount,
  parseFailedWipeLimit,
  verifyWipePassphrase,
} from "../lib/wipeProtection";
import { generateMundaneWorkspaceSeed } from "../lib/decoyTemplates";

describe("wipeProtection & mundane templates", () => {
  it("hashes and verifies backup wipe passphrase without storing plaintext", async () => {
    const stored = await createWipeVerifier("burn-998877", 15_000);
    expect(stored).not.toContain("burn-998877");
    expect(await verifyWipePassphrase("burn-998877", stored)).toBe(true);
    expect(await verifyWipePassphrase("burn-998878", stored)).toBe(false);
    expect(await verifyWipePassphrase("", stored)).toBe(false);
    expect(await verifyWipePassphrase("burn-998877", null)).toBe(false);
  });

  it("rejects short wipe passphrase and normalizes failed attempt limits", async () => {
    await expect(createWipeVerifier("12345", 15_000)).rejects.toThrow("至少需要 6 位");
    expect(parseFailedWipeLimit("10")).toBe(10);
    expect(parseFailedWipeLimit("0")).toBe(0);
    expect(parseFailedWipeLimit("1")).toBe(3);
    expect(parseFailedWipeLimit("99")).toBe(20);
    expect(parseFailedUnlockCount("4")).toBe(4);
    expect(parseFailedUnlockCount("-2")).toBe(0);
  });

  it("generates realistic mundane everyday contacts and harmless chat history", () => {
    const seed = generateMundaneWorkspaceSeed();
    expect(seed.ownerName.length).toBeGreaterThan(0);
    expect(seed.contacts.length).toBeGreaterThanOrEqual(3);
    expect(seed.contacts.length).toBeLessThanOrEqual(4);

    const names = new Set(seed.contacts.map((c) => c.name));
    expect(names.size).toBe(seed.contacts.length);

    const serialized = JSON.stringify(seed);
    expect(serialized).not.toMatch(/胁迫|duress|销毁|抹除|伪装|decoy/i);

    for (const c of seed.contacts) {
      expect(c.fingerprint).toMatch(/^[0-9a-f]{40}$/);
      expect(c.messages.length).toBeGreaterThanOrEqual(2);
      // 消息时间应从早到晚排列（minsAgo 递减）
      for (let i = 1; i < c.messages.length; i++) {
        expect(c.messages[i].minsAgo).toBeLessThanOrEqual(c.messages[i - 1].minsAgo);
      }
    }
  });
});
