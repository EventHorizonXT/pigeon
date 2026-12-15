import { describe, expect, it } from "vitest";
import { assemble, parseBlocks, randomMsgId, splitMessage } from "../lib/envelope";

function makeBinary(size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) out[i] = (i * 7 + 13) % 256;
  return out;
}

function splitTexts(binary: Uint8Array, chunkSize?: number): string[] {
  return splitMessage(binary, { chunkSize, msgId: "TESTID01" }).map((b) => b.text);
}

/** 把信封 payload 的第一个字符替换成目标字符（保证只动 base64 数据区） */
function replaceFirstPayloadChar(envelope: string, ch: string): string {
  const start = envelope.indexOf("\n\n") + 2;
  return envelope.slice(0, start) + ch + envelope.slice(start + 1);
}

describe("splitMessage / parseBlocks / assemble roundtrip", () => {
  it("小块与跨块边界数据完整重组", () => {
    const binary = makeBinary(2500);
    const texts = splitTexts(binary, 1000);
    expect(texts).toHaveLength(3);
    const { blocks } = parseBlocks(texts.join("\n---\n"));
    expect(blocks).toHaveLength(3);
    const asm = assemble(blocks);
    expect(asm.complete).toBe(true);
    expect(Array.from(asm.binary!)).toEqual(Array.from(binary));
  });

  it("单块消息", () => {
    const binary = makeBinary(50);
    const texts = splitTexts(binary, 1200);
    expect(texts).toHaveLength(1);
    const asm = assemble(parseBlocks(texts[0]).blocks);
    expect(asm.complete).toBe(true);
    expect(Array.from(asm.binary!)).toEqual(Array.from(binary));
  });

  it("空数据", () => {
    const texts = splitTexts(new Uint8Array(0));
    expect(texts).toHaveLength(1);
    const asm = assemble(parseBlocks(texts[0]).blocks);
    expect(asm.complete).toBe(true);
    expect(asm.binary!.length).toBe(0);
  });

  it("乱序到达仍可重组", () => {
    const texts = splitTexts(makeBinary(2500), 1000);
    const shuffled = [texts[2], texts[0], texts[1]].join("\n");
    const asm = assemble(parseBlocks(shuffled).blocks);
    expect(asm.complete).toBe(true);
  });

  it("重复块忽略", () => {
    const texts = splitTexts(makeBinary(2500), 1000);
    const asm = assemble(parseBlocks([...texts, texts[0]].join("\n")).blocks);
    expect(asm.complete).toBe(true);
    expect(asm.have).toEqual([1, 2, 3]);
  });
});

describe("异常场景", () => {
  it("缺块：报告缺失编号", () => {
    const texts = splitTexts(makeBinary(2500), 1000);
    const asm = assemble(parseBlocks([texts[0], texts[2]].join("\n")).blocks);
    expect(asm.complete).toBe(false);
    expect(asm.missing).toEqual([2]);
    expect(asm.have).toEqual([1, 3]);
  });

  it("块内字符被篡改：CRC 检出", () => {
    const texts = splitTexts(makeBinary(2500), 1000);
    // 把第 2 块 payload 首字符换成另一个合法 base64 字符
    const first = texts[1].charAt(texts[1].indexOf("\n\n") + 2);
    const tampered = replaceFirstPayloadChar(texts[1], first === "A" ? "B" : "A");
    expect(tampered).not.toBe(texts[1]);
    const parsed = parseBlocks([texts[0], tampered, texts[2]].join("\n")).blocks;
    const bad = parsed.find((b) => !b.ok);
    expect(bad).toBeDefined();
    expect(["crc-mismatch", "bad-base64"]).toContain(bad!.error);
    const asm = assemble(parsed);
    expect(asm.complete).toBe(false);
  });

  it("base64 非法字符：bad-base64", () => {
    const texts = splitTexts(makeBinary(100), 1200);
    const broken = replaceFirstPayloadChar(texts[0], "中");
    const parsed = parseBlocks(broken).blocks[0];
    expect(parsed.ok).toBe(false);
    expect(parsed.error).toBe("bad-base64");
  });

  it("头部损坏：bad-header", () => {
    const text = splitTexts(makeBinary(100))[0].replace(/BLOCK: 1\/1/, "BLOCK: x/y");
    const parsed = parseBlocks(text).blocks[0];
    expect(parsed.ok).toBe(false);
    expect(parsed.error).toBe("bad-header");
  });

  it("混杂无关文本仍能提取全部信封", () => {
    const texts = splitTexts(makeBinary(2500), 1000);
    const noisy = [
      "你好！下面是密文：",
      texts[0],
      "（第 1 块）",
      "转发：昨天讨论的内容如下",
      texts[1],
      texts[2],
      "以上。",
    ].join("\n");
    const asm = assemble(parseBlocks(noisy).blocks);
    expect(asm.complete).toBe(true);
  });
});

describe("消息 ID", () => {
  it("随机且格式合法", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 100; i++) {
      const id = randomMsgId();
      expect(id).toMatch(/^[0-9ABCDEFGHJKMNPQRSTVWXYZ]{8}$/);
      seen.add(id);
    }
    expect(seen.size).toBeGreaterThan(90);
  });
});
