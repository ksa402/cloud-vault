/**
 * Self-contained offline QR Code Generator (Byte mode, ECC Level L, Versions 1..10).
 * Zero external libraries or CDNs. Renders crisp SVG data or matrix for Closed Shadow DOM / pairing page.
 */

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(ecCount);
  for (const b of data) {
    const factor = b ^ res[0];
    res.copyWithin(0, 1);
    res[ecCount - 1] = 0;
    for (let i = 0; i < ecCount; i++) {
      res[i] ^= gfMul(gen[i + 1], factor);
    }
  }
  return res;
}

// Version table (Level L): [version, size, totalDataBytes, ecBytesPerBlock, numBlocksGroup1, dataPerBlock1, numBlocksGroup2, dataPerBlock2, alignPositions]
const VERSIONS_L = [
  null,
  [1, 21, 19, 7, 1, 19, 0, 0, []],
  [2, 25, 34, 10, 1, 34, 0, 0, [6, 18]],
  [3, 29, 55, 15, 1, 55, 0, 0, [6, 22]],
  [4, 33, 80, 20, 1, 80, 0, 0, [6, 26]],
  [5, 37, 108, 26, 1, 108, 0, 0, [6, 30]],
  [6, 41, 136, 18, 2, 68, 0, 0, [6, 34]],
  [7, 45, 156, 20, 2, 78, 0, 0, [6, 22, 38]],
  [8, 49, 194, 24, 2, 97, 0, 0, [6, 24, 42]],
  [9, 53, 232, 30, 2, 116, 0, 0, [6, 26, 46]],
  [10, 57, 274, 18, 2, 68, 2, 69, [6, 28, 50]],
];

const VERSION_INFO_BITS = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
};

function chooseVersion(byteLen) {
  for (let v = 1; v <= 10; v++) {
    const cap = VERSIONS_L[v][2];
    const headerBits = 4 + (v < 10 ? 8 : 16);
    if (Math.ceil((headerBits + byteLen * 8) / 8) <= cap) return v;
  }
  throw new Error('QR payload exceeds Version 10 capacity (271 bytes)');
}

function encodeDataCodewords(bytes, version) {
  const cap = VERSIONS_L[version][2];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  // Terminator up to 4 zero bits
  const maxBits = cap * 8;
  for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const out = new Uint8Array(cap);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    out[idx++] = b;
  }
  const pads = [0xec, 0x11];
  let p = 0;
  while (idx < cap) out[idx++] = pads[p++ & 1];
  return out;
}

function interleaveCodewords(data, version) {
  const [, , , ecPerBlock, g1Count, g1Len, g2Count, g2Len] = VERSIONS_L[version];
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let i = 0; i < g1Count; i++) {
    const blk = data.slice(off, off + g1Len);
    off += g1Len;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Count; i++) {
    const blk = data.slice(off, off + g2Len);
    off += g2Len;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecPerBlock));
  }
  const maxDataLen = Math.max(g1Len, g2Len);
  const result = [];
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) result.push(blk[i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) result.push(blk[i]);
  }
  return new Uint8Array(result);
}

function computeFormatBits(mask) {
  // ECC Level L = 01
  const data = (0b01 << 3) | mask;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

export function generateQrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  const version = chooseVersion(bytes.length);
  const [, size, , , , , , , align] = VERSIONS_L[version];
  const codewords = interleaveCodewords(encodeDataCodewords(bytes, version), version);

  const grid = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    grid[r][c] = dark ? 1 : 0;
    isFunc[r][c] = 1;
  };

  // Finder patterns + separators
  const drawFinder = (top, left) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const dark =
          r >= 0 && r <= 6 && c >= 0 && c <= 6 &&
          (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFunc(top + r, left + c, dark);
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
  for (const r of align) {
    for (const c of align) {
      if ((r < 9 && c < 9) || (r < 9 && c >= size - 8) || (r >= size - 8 && c < 9)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info areas & dark module
  for (let i = 0; i <= 8; i++) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true); // Dark module

  // Version info (v >= 7)
  if (version >= 7) {
    const vBits = VERSION_INFO_BITS[version];
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = (i % 3) + size - 11;
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place data bits in zigzag columns
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r][c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx++;
        }
        grid[r][c] = dark ? 1 : 0;
      }
    }
  }

  // Mask 0 ((r + c) % 2 === 0) — deterministic, clean, universally readable
  const mask = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!isFunc[r][c] && (r + c) % 2 === 0) grid[r][c] ^= 1;
    }
  }

  // Write format bits
  const fmt = computeFormatBits(mask);
  for (let i = 0; i < 6; i++) setFunc(8, i, ((fmt >>> (14 - i)) & 1) === 1);
  setFunc(8, 7, ((fmt >>> 8) & 1) === 1);
  setFunc(8, 8, ((fmt >>> 7) & 1) === 1);
  setFunc(7, 8, ((fmt >>> 6) & 1) === 1);
  for (let i = 0; i < 6; i++) setFunc(5 - i, 8, ((fmt >>> (5 - i)) & 1) === 1);

  for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, ((fmt >>> i) & 1) === 1);
  for (let i = 0; i < 7; i++) setFunc(size - 7 + i, 8, ((fmt >>> (14 - i)) & 1) === 1);

  return { size, grid, version };
}

/**
 * Renders a QR matrix into an SVG DOM element (no innerHTML!).
 */
export function renderQrSvgElement(doc, text, pixelSize = 200) {
  const { size, grid } = generateQrMatrix(text);
  const quiet = 4;
  const full = size + quiet * 2;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = doc.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${full} ${full}`);
  svg.setAttribute('width', String(pixelSize));
  svg.setAttribute('height', String(pixelSize));
  svg.setAttribute('shape-rendering', 'crispEdges');

  const bg = doc.createElementNS(ns, 'rect');
  bg.setAttribute('width', String(full));
  bg.setAttribute('height', String(full));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);

  let d = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (grid[r][c]) {
        d += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  const path = doc.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#000000');
  svg.appendChild(path);
  return svg;
}
