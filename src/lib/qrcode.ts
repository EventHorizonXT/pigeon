// 零外部依赖 ISO/IEC 18004 二维码（QR Code）纯 TypeScript 编码器（Byte 模式，纠错等级 M，支持版本 1–20，最高 666 UTF-8 字节）
// 专用于本机离线生成「中继 + 指纹/Bundle 摘要」配网二维码，绝不向任何第三方二维码 API 外发敏感链接或口令。

export interface QrMatrix {
  version: number;
  size: number;
  /** size × size 布尔矩阵，true 表示深色模块 */
  modules: boolean[];
}

// ISO/IEC 18004 Table 9 — EC Level M (Versions 1..=20):
// [ecCodewordsPerBlock, group1Blocks, group1DataCW, group2Blocks, group2DataCW]
const EC_M_TABLE: ReadonlyArray<readonly [number, number, number, number, number]> = [
  [10, 1, 16, 0, 0],   // V1  (26)
  [16, 1, 28, 0, 0],   // V2  (44)
  [26, 1, 44, 0, 0],   // V3  (70)
  [18, 2, 32, 0, 0],   // V4  (100)
  [24, 2, 43, 0, 0],   // V5  (134)
  [16, 4, 27, 0, 0],   // V6  (172)
  [18, 4, 31, 0, 0],   // V7  (196)
  [22, 2, 38, 2, 39],  // V8  (242)
  [22, 3, 36, 2, 37],  // V9  (292)
  [26, 4, 43, 1, 44],  // V10 (346)
  [30, 1, 50, 4, 51],  // V11 (404)
  [22, 6, 36, 2, 37],  // V12 (466)
  [22, 8, 37, 1, 38],  // V13 (532)
  [24, 4, 40, 5, 41],  // V14 (581)
  [24, 5, 41, 5, 42],  // V15 (655)
  [28, 7, 45, 3, 46],  // V16 (733)
  [28, 10, 46, 1, 47], // V17 (815)
  [26, 9, 43, 4, 44],  // V18 (901)
  [26, 3, 44, 11, 45], // V19 (991)
  [26, 3, 41, 13, 42], // V20 (1085)
];

// ISO/IEC 18004 Annex E — Alignment pattern center coordinates (Versions 1..=20)
const ALIGNMENT_POSITIONS: ReadonlyArray<readonly number[]> = [
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
];

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecCount - 1] = gfMul(gen[ecCount], factor);
  }
  return rem;
}

function bchFormatBits(ecLevelBits: number, mask: number): number {
  const data = ((ecLevelBits & 3) << 3) | (mask & 7);
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem >> (i + 10)) & 1) {
      rem ^= 0x537 << i;
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version: number): number {
  let rem = version << 12;
  for (let i = 5; i >= 0; i--) {
    if ((rem >> (i + 12)) & 1) {
      rem ^= 0x1f25 << i;
    }
  }
  return (version << 12) | rem;
}

function selectVersionForBytes(byteLen: number): number {
  for (let v = 1; v <= EC_M_TABLE.length; v++) {
    const [, g1b, g1d, g2b, g2d] = EC_M_TABLE[v - 1];
    const totalDataBytes = g1b * g1d + g2b * g2d;
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= totalDataBytes * 8) {
      return v;
    }
  }
  throw new Error("二维码内容超过最大容量上限（666 字节）");
}

function buildCodewords(bytes: Uint8Array, version: number): Uint8Array {
  const [ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = EC_M_TABLE[version - 1];
  const totalDataBytes = g1Blocks * g1Data + g2Blocks * g2Data;
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };

  // Byte mode indicator (0100) + character count + raw UTF-8 bytes
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }
  // Terminator (up to 4 zero bits)
  const capBits = totalDataBytes * 8;
  const term = Math.min(4, capBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(totalDataBytes);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    dataCw[byteIdx++] = b;
  }
  // Pad bytes alternating 0xEC, 0x11
  let toggle = true;
  while (byteIdx < totalDataBytes) {
    dataCw[byteIdx++] = toggle ? 0xec : 0x11;
    toggle = !toggle;
  }

  // Split into RS blocks and compute ECC
  const dataBlocks: Uint8Array[] = [];
  const eccBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = dataCw.subarray(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    eccBlocks.push(rsComputeEcc(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = dataCw.subarray(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    eccBlocks.push(rsComputeEcc(blk, ecPerBlock));
  }

  // Interleave data codewords, then ECC codewords
  const maxDataLen = Math.max(g1Data, g2Data);
  const totalCw = totalDataBytes + (g1Blocks + g2Blocks) * ecPerBlock;
  const out = new Uint8Array(totalCw);
  let pos = 0;
  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      if (col < dataBlocks[b].length) out[pos++] = dataBlocks[b][col];
    }
  }
  for (let col = 0; col < ecPerBlock; col++) {
    for (let b = 0; b < eccBlocks.length; b++) {
      out[pos++] = eccBlocks[b][col];
    }
  }
  return out;
}

function buildBaseMatrix(version: number): { size: number; modules: boolean[]; isFunction: boolean[] } {
  const size = version * 4 + 17;
  const modules = new Array<boolean>(size * size).fill(false);
  const isFunction = new Array<boolean>(size * size).fill(false);

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    modules[r * size + c] = dark;
    isFunction[r * size + c] = true;
  };

  // Finder patterns + 1-module white separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (isBorder || isCenter));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const align = ALIGNMENT_POSITIONS[version - 1];
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) {
        continue;
      }
      const cr = align[i];
      const cc = align[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(cr + dr, cc + dc, dist === 0 || dist === 2);
        }
      }
    }
  }

  // Reserve format info areas + fixed dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFunc(8, i, false);
    setFunc(i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version information blocks (V >= 7)
  if (version >= 7) {
    const vBits = bchVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  return { size, modules, isFunction };
}

function drawFormatInfo(modules: boolean[], size: number, mask: number): void {
  // EC Level M indicator bits = 0b00
  const bits = bchFormatBits(0b00, mask);
  const set = (r: number, c: number, dark: boolean) => {
    modules[r * size + c] = dark;
  };
  // Around top-left finder
  for (let i = 0; i <= 5; i++) set(8, i, ((bits >> (14 - i)) & 1) === 1);
  set(8, 7, ((bits >> 8) & 1) === 1);
  set(8, 8, ((bits >> 7) & 1) === 1);
  set(7, 8, ((bits >> 6) & 1) === 1);
  for (let i = 9; i < 15; i++) set(14 - i, 8, ((bits >> (14 - i)) & 1) === 1);

  // Split across bottom-left and top-right finders
  for (let i = 0; i < 7; i++) set(size - 1 - i, 8, ((bits >> (14 - i)) & 1) === 1);
  for (let i = 7; i < 15; i++) set(8, size - 15 + i, ((bits >> (14 - i)) & 1) === 1);
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(modules: boolean[], size: number): number {
  let score = 0;
  // Rule 1: runs of 5+ same-color modules in rows/cols
  for (let r = 0; r < size; r++) {
    let runColor = modules[r * size];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      const v = modules[r * size + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      const v = modules[r * size + c];
      if (v === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = v;
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  // Rule 2: 2x2 solid blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r * size + c];
      if (v === modules[r * size + c + 1] && v === modules[(r + 1) * size + c] && v === modules[(r + 1) * size + c + 1]) {
        score += 3;
      }
    }
  }
  // Rule 3: finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101) in rows and columns (+40 each)
  const isFinderLike = (bits: number): boolean => bits === 0b10111010000 || bits === 0b00001011101;
  for (let r = 0; r < size; r++) {
    let win = 0;
    for (let c = 0; c < size; c++) {
      win = ((win << 1) | (modules[r * size + c] ? 1 : 0)) & 0x7ff;
      if (c >= 10 && isFinderLike(win)) score += 40;
    }
  }
  for (let c = 0; c < size; c++) {
    let win = 0;
    for (let r = 0; r < size; r++) {
      win = ((win << 1) | (modules[r * size + c] ? 1 : 0)) & 0x7ff;
      if (r >= 10 && isFinderLike(win)) score += 40;
    }
  }
  // Rule 4: dark ratio balance
  let dark = 0;
  for (let i = 0; i < modules.length; i++) if (modules[i]) dark++;
  const pct = (dark * 100) / modules.length;
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const version = selectVersionForBytes(bytes.length);
  const codewords = buildCodewords(bytes, version);
  const { size, modules: baseModules, isFunction } = buildBaseMatrix(version);

  // Place data bits in upward/downward zigzag columns (skipping vertical timing col 6)
  const placed = baseModules.slice();
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunction[r * size + c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          dark = ((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx++;
        }
        placed[r * size + c] = dark;
      }
    }
    upward = !upward;
  }

  // Evaluate all 8 masks and choose the lowest penalty
  let bestMask = 0;
  let bestScore = Number.POSITIVE_INFINITY;
  let bestModules = placed;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = placed.slice();
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunction[r * size + c] && maskBit(mask, r, c)) {
          candidate[r * size + c] = !candidate[r * size + c];
        }
      }
    }
    drawFormatInfo(candidate, size, mask);
    const sc = penaltyScore(candidate, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = mask;
      bestModules = candidate;
    }
  }
  void bestMask;
  return { version, size, modules: bestModules };
}

/** 将 QR 矩阵转为紧凑单 `<path>` SVG 路径字符串（quietZone 默认 4 模块） */
export function qrMatrixToSvgPath(matrix: QrMatrix, quietZone = 4): {
  viewBoxSize: number;
  pathD: string;
} {
  const { size, modules } = matrix;
  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r * size + c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[r * size + c]) c++;
      const w = c - start;
      parts.push(`M${start + quietZone},${r + quietZone}h${w}v1h-${w}z`);
    }
  }
  return {
    viewBoxSize: size + quietZone * 2,
    pathD: parts.join(""),
  };
}
