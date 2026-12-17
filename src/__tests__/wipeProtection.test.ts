import { describe, expect, it, vi } from "vitest";
import {
  createPrimaryPassphraseVerifier,
  createWipeVerifier,
  inspectWipeVerifier,
  parseFailedUnlockCount,
  parseFailedWipeLimit,
  verifyPrimaryPassphrase,
  verifyPrimaryPassphraseDetailed,
  verifyWipePassphrase,
  verifyWipePassphraseDetailed,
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

  it("delegates PBKDF2 verifiers to native Tauri pigeon-core bridge with structured outcomes and stays fail-closed", async () => {
    const validVerifier = await createWipeVerifier("burn-native-1", 12_000);
    const validPrimary = await createPrimaryPassphraseVerifier("main-native-1", 12_000);
    const wrongCostVerifier = await createWipeVerifier("burn-native-1", 15_000);

    const calls: Array<{ cmd: string; args: Record<string, unknown> }> = [];
    const mockInvoke = vi.fn(async (cmd: string, args: Record<string, unknown>): Promise<unknown> => {
      calls.push({ cmd, args });
      if (cmd === "core_create_wipe_verifier") return validVerifier;
      if (cmd === "core_verify_wipe_passphrase") return { status: "match" };
      if (cmd === "core_create_primary_passphrase_verifier") return validPrimary;
      if (cmd === "core_verify_primary_passphrase") return { status: "mismatch" };
      throw new Error(`unexpected cmd: ${cmd}`);
    });

    const g = globalThis as unknown as { window?: Record<string, unknown> };
    const hadWindow = "window" in g && g.window !== undefined;
    const win = hadWindow ? g.window! : {};
    const prev = win.__TAURI_INTERNALS__;
    g.window = win;
    win.__TAURI_INTERNALS__ = { invoke: mockInvoke };
    try {
      expect(await createWipeVerifier("burn-native-1", 12_000)).toBe(validVerifier);
      expect(await verifyWipePassphraseDetailed("burn-native-1", validVerifier)).toEqual({ status: "match" });
      expect(await createPrimaryPassphraseVerifier("main-native-1", 12_000)).toBe(validPrimary);
      expect(await verifyPrimaryPassphraseDetailed("wrong-main", validPrimary)).toEqual({ status: "mismatch" });

      expect(calls).toEqual([
        { cmd: "core_create_wipe_verifier", args: { passphrase: "burn-native-1", iters: 12_000 } },
        { cmd: "core_verify_wipe_passphrase", args: { passphrase: "burn-native-1", storedRaw: validVerifier } },
        { cmd: "core_create_primary_passphrase_verifier", args: { passphrase: "main-native-1", iters: 12_000 } },
        { cmd: "core_verify_primary_passphrase", args: { passphrase: "wrong-main", storedRaw: validPrimary } },
      ]);

      // Local fail-closed checks reject invalid inputs before hitting IPC and return distinct corrupted/absent outcomes
      const countBefore = mockInvoke.mock.calls.length;
      await expect(createWipeVerifier("short", 12_000)).rejects.toThrow("至少需要 6 位");
      expect((await verifyWipePassphraseDetailed("burn-native-1", "{corrupted")).status).toBe("corrupted");
      expect(await verifyWipePassphraseDetailed("burn-native-1", null)).toEqual({ status: "absent" });
      expect((await verifyPrimaryPassphraseDetailed("main-native-1", "{corrupted")).status).toBe("corrupted");
      expect(mockInvoke.mock.calls.length).toBe(countBefore);

      // Native bridge returning corrupted outcome stays distinct from mismatch
      mockInvoke.mockResolvedValueOnce({ status: "corrupted", reason: "native corrupted" });
      expect(await verifyPrimaryPassphraseDetailed("main-native-1", validPrimary)).toEqual({
        status: "corrupted",
        reason: "native corrupted",
      });

      // Native bridge returning unexpected shape (e.g. bare boolean or null) MUST fail closed by throwing
      mockInvoke.mockResolvedValueOnce(false);
      await expect(verifyWipePassphraseDetailed("burn-native-1", validVerifier)).rejects.toThrow("无效的校验结果格式");
      mockInvoke.mockResolvedValueOnce({ status: "unknown-state" });
      await expect(verifyPrimaryPassphrase("main-native-1", validPrimary)).rejects.toThrow("未知或损坏的校验状态");

      // Native IPC rejection MUST propagate without silent WebCrypto fallback
      mockInvoke.mockRejectedValueOnce(new Error("ipc channel closed"));
      await expect(verifyPrimaryPassphraseDetailed("main-native-1", validPrimary)).rejects.toThrow(
        "ipc channel closed",
      );

      // Native create returning malformed record or mismatched iteration cost MUST fail closed
      mockInvoke.mockResolvedValueOnce("{corrupted");
      await expect(createWipeVerifier("burn-native-1", 12_000)).rejects.toThrow("无效或迭代成本不匹配");
      mockInvoke.mockResolvedValueOnce(wrongCostVerifier);
      await expect(createWipeVerifier("burn-native-1", 12_000)).rejects.toThrow("无效或迭代成本不匹配");
      mockInvoke.mockResolvedValueOnce(wrongCostVerifier);
      await expect(createPrimaryPassphraseVerifier("main-native-1", 12_000)).rejects.toThrow("无效或迭代成本不匹配");

      // Unified serialized-record policy edge cases match Rust kdf.rs
      const parsed = JSON.parse(validVerifier) as { saltB64: string; hashB64: string };
      expect(
        inspectWipeVerifier(
          `{"v":1,"alg":"PBKDF2-SHA256","iters":310000.0,"saltB64":"${parsed.saltB64}","hashB64":"${parsed.hashB64}"}`,
        ).state,
      ).toBe("valid");
      expect(
        inspectWipeVerifier(
          `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${parsed.saltB64.replace(/=+$/, "")}","hashB64":"${parsed.hashB64}"}`,
        ).state,
      ).toBe("corrupted");
      expect(
        inspectWipeVerifier(
          `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${parsed.saltB64.slice(0, 8)}\\n${parsed.saltB64.slice(8)}","hashB64":"${parsed.hashB64}"}`,
        ).state,
      ).toBe("corrupted");
      expect(
        inspectWipeVerifier(
          `{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"${parsed.saltB64}","hashB64":"${parsed.hashB64}","pad":"${"密".repeat(1500)}"}`,
        ).state,
      ).toBe("corrupted");
    } finally {
      if (prev === undefined) delete win.__TAURI_INTERNALS__;
      else win.__TAURI_INTERNALS__ = prev;
      if (!hadWindow) delete g.window;
    }
  });
});
