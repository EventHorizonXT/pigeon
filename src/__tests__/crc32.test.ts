import { describe, expect, it } from "vitest";
import { crc32, crc32Hex } from "../lib/crc32";

describe("crc32", () => {
  it("标准测试向量", () => {
    // 常用标准向量
    expect(crc32Hex(new TextEncoder().encode("123456789"))).toBe("CBF43926");
    expect(crc32Hex(new Uint8Array(0))).toBe("00000000");
    expect(crc32(new TextEncoder().encode("The quick brown fox jumps over the lazy dog"))).toBe(0x414fa339);
  });

  it("单字节不同结果不同", () => {
    expect(crc32(new Uint8Array([1]))).not.toBe(crc32(new Uint8Array([2])));
  });
});
