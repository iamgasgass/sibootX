'use strict';
// PNG without a picture library: an app icon the user chose checked and made
// into the icon files signing puts in the app; Apple's CgBI PNGs in an IPA
// made plain. 8-bit PNGs, not interlaced: grey, RGB, grey and alpha, RGBA.

const zlib = require('zlib');
const { crc32 } = require('./util');

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CHANNELS = { 0: 1, 2: 3, 4: 2, 6: 4 };
const MOST = 2048;

function chunk(kind, body) {
  const head = Buffer.alloc(4); head.writeUInt32BE(body.length, 0);
  const kb = Buffer.concat([Buffer.from(kind, 'latin1'), body]);
  const tail = Buffer.alloc(4); tail.writeUInt32BE(crc32(kb), 0);
  return Buffer.concat([head, kb, tail]);
}

/** [width, height] from a PNG's header, or null. */
function sizeOf(data) {
  if (data.length < 24 || !data.subarray(0, 8).equals(SIGNATURE) || data.toString('latin1', 12, 16) !== 'IHDR') {
    return null;
  }
  return [data.readUInt32BE(16), data.readUInt32BE(20)];
}

/** [width, height, RGB Buffer], alpha put over white. Throws. */
function decode(data) {
  if (!data.subarray(0, 8).equals(SIGNATURE)) throw new Error('not a PNG');
  let at = 8, ihdr = null;
  const idat = [];
  while (at + 8 <= data.length) {
    const n = data.readUInt32BE(at);
    const kind = data.toString('latin1', at + 4, at + 8), body = data.subarray(at + 8, at + 8 + n);
    if (body.length !== n) throw new Error('a cut PNG');
    if (kind === 'IHDR') ihdr = body;
    else if (kind === 'IDAT') idat.push(body);
    else if (kind === 'IEND') break;
    at += 12 + n;
  }
  if (!ihdr || ihdr.length !== 13) throw new Error('a PNG without its header');
  const width = ihdr.readUInt32BE(0), height = ihdr.readUInt32BE(4);
  const depth = ihdr[8], color = ihdr[9], interlace = ihdr[12];
  if (depth !== 8 || !(color in CHANNELS) || interlace) throw new Error('only 8-bit PNGs that are not interlaced');
  if (!(width > 0 && width <= MOST && height > 0 && height <= MOST)) throw new Error('too big');
  const channels = CHANNELS[color], stride = width * channels;
  let raw;
  try { raw = zlib.inflateSync(Buffer.concat(idat)); } catch (e) { throw new Error('damaged: ' + e.message); }
  if (raw.length !== (stride + 1) * height) throw new Error('damaged: wrong size');
  return [width, height, toRgb(unfilter(raw, stride, height, channels), channels)];
}

/** The rows of a PNG's image data with their filters undone. */
function unfilter(raw, stride, height, bpp) {
  const out = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const at = y * (stride + 1), kind = raw[at], o = y * stride, p = o - stride;
    for (let i = 0; i < stride; i++) {
      const x = raw[at + 1 + i];
      const a = i >= bpp ? out[o + i - bpp] : 0;
      const b = y ? out[p + i] : 0;
      let v;
      if (kind === 0) v = x;
      else if (kind === 1) v = x + a;
      else if (kind === 2) v = x + b;
      else if (kind === 3) v = x + ((a + b) >> 1);
      else if (kind === 4) {
        const c = y && i >= bpp ? out[p + i - bpp] : 0;
        const q = a + b - c, pa = Math.abs(q - a), pb = Math.abs(q - b), pc = Math.abs(q - c);
        v = x + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c);
      } else throw new Error('damaged: filter ' + kind);
      out[o + i] = v & 255;
    }
  }
  return out;
}

function toRgb(pixels, channels) {
  if (channels === 3) return pixels;
  const n = pixels.length / channels, rgb = Buffer.alloc(n * 3);
  for (let i = 0; i < n; i++) {
    if (channels === 1) { rgb[i * 3] = rgb[i * 3 + 1] = rgb[i * 3 + 2] = pixels[i]; continue; }
    const alpha = pixels[i * channels + channels - 1];
    for (let c = 0; c < 3; c++) {
      const v = channels === 2 ? pixels[i * 2] : pixels[i * 4 + c];
      rgb[i * 3 + c] = Math.floor((v * alpha + 255 * (255 - alpha) + 127) / 255);
    }
  }
  return rgb;
}

/** An RGB PNG (8-bit, no filters). */
function encode(width, height, rgb) {
  const stride = width * 3, rows = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) rgb.copy(rows, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([SIGNATURE, chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(rows, { level: 9 })),
    chunk('IEND', Buffer.alloc(0))]);
}

/** The middle square of an RGB picture: [side, RGB]. */
function square(width, height, rgb) {
  const side = Math.min(width, height), left = (width - side) >> 1, top = (height - side) >> 1;
  const out = Buffer.alloc(side * side * 3);
  for (let y = 0; y < side; y++) rgb.copy(out, y * side * 3, ((top + y) * width + left) * 3, ((top + y) * width + left + side) * 3);
  return [side, out];
}

/** A square RGB picture of `side` px made `size` px. */
function resized(side, rgb, size) {
  const k = Math.max(1, Math.floor(side / size));
  if (k > 1) {
    const small = Math.floor(side / k), out = Buffer.alloc(small * small * 3), n = k * k;
    for (let y = 0; y < small; y++) {
      for (let x = 0; x < small; x++) {
        for (let c = 0; c < 3; c++) {
          let total = 0;
          for (let dy = 0; dy < k; dy++) {
            const at = ((y * k + dy) * side + x * k) * 3 + c;
            for (let dx = 0; dx < k; dx++) total += rgb[at + dx * 3];
          }
          out[(y * small + x) * 3 + c] = Math.floor((total + (n >> 1)) / n);
        }
      }
    }
    side = small; rgb = out;
  }
  if (side === size) return rgb;
  const out = Buffer.alloc(size * size * 3), scale = side / size;
  for (let y = 0; y < size; y++) {
    const fy = Math.max(0, (y + 0.5) * scale - 0.5), y0 = Math.min(Math.floor(fy), side - 1);
    const y1 = Math.min(y0 + 1, side - 1), wy = fy - Math.floor(fy);
    for (let x = 0; x < size; x++) {
      const fx = Math.max(0, (x + 0.5) * scale - 0.5), x0 = Math.min(Math.floor(fx), side - 1);
      const x1 = Math.min(x0 + 1, side - 1), wx = fx - Math.floor(fx);
      for (let c = 0; c < 3; c++) {
        const a = rgb[(y0 * side + x0) * 3 + c] * (1 - wx) + rgb[(y0 * side + x1) * 3 + c] * wx;
        const b = rgb[(y1 * side + x0) * 3 + c] * (1 - wx) + rgb[(y1 * side + x1) * 3 + c] * wx;
        out[(y * size + x) * 3 + c] = Math.floor(a * (1 - wy) + b * wy + 0.5);
      }
    }
  }
  return out;
}

module.exports = { SIGNATURE, chunk, sizeOf, decode, unfilter, toRgb, encode, square, resized };
