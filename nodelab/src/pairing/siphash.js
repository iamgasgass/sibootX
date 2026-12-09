'use strict';
// SipHash-2-4 (Aumasson & Bernstein, public domain algorithm). Returns a BigInt.

const M = (1n << 64n) - 1n;
const rotl = (x, b) => ((x << BigInt(b)) | (x >> BigInt(64 - b))) & M;

function siphash24(key, data) {
  const k0 = key.readBigUInt64LE(0), k1 = key.readBigUInt64LE(8);
  let v0 = k0 ^ 0x736F6D6570736575n, v1 = k1 ^ 0x646F72616E646F6Dn;
  let v2 = k0 ^ 0x6C7967656E657261n, v3 = k1 ^ 0x7465646279746573n;
  function rnd() {
    v0 = (v0 + v1) & M; v1 = rotl(v1, 13) ^ v0; v0 = rotl(v0, 32);
    v2 = (v2 + v3) & M; v3 = rotl(v3, 16) ^ v2;
    v0 = (v0 + v3) & M; v3 = rotl(v3, 21) ^ v0;
    v2 = (v2 + v1) & M; v1 = rotl(v1, 17) ^ v2; v2 = rotl(v2, 32);
  }
  const n = data.length - data.length % 8;
  for (let i = 0; i < n; i += 8) {
    const m = data.readBigUInt64LE(i);
    v3 ^= m; rnd(); rnd(); v0 ^= m;
  }
  let last = BigInt(data.length & 0xff) << 56n;
  for (let i = n; i < data.length; i++) last |= BigInt(data[i]) << BigInt(8 * (i - n));
  v3 ^= last; rnd(); rnd(); v0 ^= last;
  v2 ^= 0xffn;
  rnd(); rnd(); rnd(); rnd();
  return v0 ^ v1 ^ v2 ^ v3;
}

module.exports = { siphash24 };
