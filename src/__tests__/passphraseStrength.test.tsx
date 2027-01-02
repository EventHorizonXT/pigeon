import { describe, expect, it } from "vitest";
import { estimatePassphrase } from "../components/PassphraseStrength";

describe("口令强度提示", () => {
  it("keeps the six-character compatibility floor while recommending stronger secrets", () => {
    expect(estimatePassphrase("123456")).toBe(1);
    expect(estimatePassphrase("abc123")).toBe(1);
    expect(estimatePassphrase("correct horse battery")).toBeGreaterThanOrEqual(2);
    expect(estimatePassphrase("A9!very-long-password-2027")).toBe(3);
  });
});
