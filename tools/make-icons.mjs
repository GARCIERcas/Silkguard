// Builds icons/icon-{16,32,48,128}.png from a frame of Camel Caravan Dusk:
// a square crop around the sun and the caravan, drawn as halftone dots in the
// piece's own palette on the DesignBookmark stage card (#171717).
// Run: node tools/make-icons.mjs
import { writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import * as piece from "../vendor/ascii-magic/pieces/camel-caravan-dusk.js";

const frame = piece.default()(3.2);
const T = frame.text.split("\n").map((r) => [...r]);
const C = frame.color.split("\n").map((r) => [...r]);
const pal = piece.meta.palette;
const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const LV = { "▁": 0.135, "▂": 0.257, "▃": 0.378, "▄": 0.51, "▅": 0.635, "▆": 0.757, "▇": 0.878, "█": 1 };

// crop: 56 x 56 cells centred under the sun (sun at 124, 61)
const CX = 96, CY = 44, CS = 56;

function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function png(w, h, px) {
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 6;
  const raw = Buffer.alloc((w * 4 + 1) * h);
  for (let y = 0; y < h; y++) { raw[y * (w * 4 + 1)] = 0; px.copy(raw, y * (w * 4 + 1) + 1, y * w * 4, (y + 1) * w * 4); }
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

function render(size) {
  const SS = 4, N = size * SS, buf = new Float32Array(N * N * 4);
  const R = N * 0.22; // corner radius, like the stage card
  const inRound = (x, y) => {
    const dx = Math.max(R - x, 0, x - (N - R)), dy = Math.max(R - y, 0, y - (N - R));
    return dx * dx + dy * dy <= R * R;
  };
  // dots per side: fewer on small icons so they stay readable
  const grid = size <= 16 ? 10 : size <= 32 ? 16 : size <= 48 ? 22 : 34, cell = N / grid;
  for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) {
    const i = (y * N + x) * 4;
    if (!inRound(x + 0.5, y + 0.5)) continue;
    buf[i] = 0x17; buf[i + 1] = 0x17; buf[i + 2] = 0x17; buf[i + 3] = 255;
  }
  for (let gy = 0; gy < grid; gy++) for (let gx = 0; gx < grid; gx++) {
    const sx = CX + Math.floor(((gx + 0.5) / grid) * CS), sy = CY + Math.floor(((gy + 0.5) / grid) * CS);
    const k = C[sy][sx], hex = pal[k];
    if (!hex) continue;
    const c = rgb(hex), lum = (0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]) / 255;
    const t = Math.pow((LV[T[sy][sx]] ?? 0.6) * lum, 0.62);
    const rad = Math.max(0.12, Math.min(0.62, t * 0.7)) * cell;
    const mx = Math.max(...c, 1), f = (255 / mx) * 0.82 + 0.18; // brighten, as the "dots" look does
    const col = c.map((v) => Math.min(255, v * f));
    const ox = (gx + 0.5) * cell, oy = (gy + 0.5) * cell;
    for (let y = Math.floor(oy - rad); y <= oy + rad; y++) for (let x = Math.floor(ox - rad); x <= ox + rad; x++) {
      if (x < 0 || y < 0 || x >= N || y >= N || !inRound(x + 0.5, y + 0.5)) continue;
      if ((x + 0.5 - ox) ** 2 + (y + 0.5 - oy) ** 2 > rad * rad) continue;
      const i = (y * N + x) * 4;
      buf[i] = col[0]; buf[i + 1] = col[1]; buf[i + 2] = col[2]; buf[i + 3] = 255;
    }
  }
  // box-downsample with premultiplied alpha
  const out = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    let r = 0, g = 0, b = 0, a = 0;
    for (let j = 0; j < SS; j++) for (let i = 0; i < SS; i++) {
      const p = ((y * SS + j) * N + x * SS + i) * 4, al = buf[p + 3] / 255;
      r += buf[p] * al; g += buf[p + 1] * al; b += buf[p + 2] * al; a += al;
    }
    const o = (y * size + x) * 4;
    out[o] = a ? r / a : 0; out[o + 1] = a ? g / a : 0; out[o + 2] = a ? b / a : 0; out[o + 3] = Math.round((a / (SS * SS)) * 255);
  }
  return png(size, size, out);
}

for (const s of [16, 32, 48, 128]) {
  writeFileSync(new URL(`../icons/icon-${s}.png`, import.meta.url), render(s));
  console.log("icons/icon-" + s + ".png");
}
