'use strict';
// BLAKE2s (RFC 7693), for WireGuard (device/wireguard.js): its hash, its
// HMAC and its keyed 16-byte MAC. Node's crypto has `blake2s256` only where
// its OpenSSL was built with it, and never a key or a shorter digest, so it's
// here in plain JavaScript; WireGuard hashes only a few hundred bytes per
// handshake, and nothing per data packet.

const IV = new Uint32Array([0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]);
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

function compress(h, block, t, last) {
  const v = new Uint32Array(16);
  const m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) m[i] = block.readUInt32LE(i * 4);
  for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
  v[12] ^= t >>> 0;
  v[13] ^= Math.floor(t / 0x100000000) >>> 0;
  if (last) v[14] = ~v[14];
  const g = (a, b, c, d, x, y) => {
    v[a] = v[a] + v[b] + x; v[d] = rotr(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d]; v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y; v[d] = rotr(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d]; v[b] = rotr(v[b] ^ v[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    const s = SIGMA[r];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

/** BLAKE2s of `data` (a Buffer, or several joined), `outlen` bytes (1–32),
 *  keyed with `key` (up to 32 bytes) or not. */
function blake2s(data, { key = null, outlen = 32 } = {}) {
  if (Array.isArray(data)) data = Buffer.concat(data);
  const keylen = key ? key.length : 0;
  if (outlen < 1 || outlen > 32 || keylen > 32) throw new RangeError('blake2s: bad length');
  const h = new Uint32Array(IV);
  h[0] ^= 0x01010000 ^ (keylen << 8) ^ outlen;
  let input = data;
  if (keylen) {
    const k = Buffer.alloc(64);
    key.copy(k);
    input = Buffer.concat([k, data]);
  }
  const blocks = Math.max(1, Math.ceil(input.length / 64));
  let t = 0;
  for (let b = 0; b < blocks; b++) {
    const last = b === blocks - 1;
    const block = Buffer.alloc(64);
    input.copy(block, 0, b * 64, Math.min(input.length, b * 64 + 64));
    t = last ? input.length : t + 64;
    compress(h, block, t, last);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32LE(h[i], i * 4);
  return out.subarray(0, outlen);
}

/** HMAC with BLAKE2s (block 64 bytes), as WireGuard's KDF uses it. */
function hmac(key, data) {
  if (key.length > 64) key = blake2s(key);
  const k = Buffer.alloc(64);
  key.copy(k);
  const ipad = Buffer.alloc(64), opad = Buffer.alloc(64);
  for (let i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
  return blake2s([opad, blake2s([ipad, data])]);
}

module.exports = { blake2s, hmac };
