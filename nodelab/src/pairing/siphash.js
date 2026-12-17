'use strict';
// SipHash-2-4 (Aumasson & Bernstein, public domain algorithm), and the authTag
// an iPhone publishes in its `_remotepairing._tcp` TXT record. The identifier
// that record publishes is opaque: neither the UDID nor the identifier pairing
// gave. The iPhone proves who it is to the hosts paired with it through
// authTag, SipHash-2-4 keyed with the altIRK it sent in pair-setup, over that
// identifier (pymobiledevice3's _match_remote_pair_record, jkcoxson/idevice's
// PeerDevice::validate_auth_tag). The a-Shell build's pairing/siphash.py.

const nodeCrypto = require('crypto');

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

/** The 6-byte authTag: SipHash-2-4(key=altIRK, msg=identifier), its 8-byte
 *  little-endian result's first six bytes in reverse order. */
function authTag(altIrk, identifier) {
  const tag = Buffer.alloc(8);
  tag.writeBigUInt64LE(siphash24(altIrk, Buffer.from(identifier)), 0);
  return Buffer.from([5, 4, 3, 2, 1, 0].map(i => tag[i]));
}

/** Whether `tag` (base64, as the TXT record has it) is the one the iPhone
 *  holding `altIrk` publishes for `identifier`. */
function authTagMatches(altIrk, identifier, tag) {
  if (!Buffer.isBuffer(altIrk) || altIrk.length !== 16 || !identifier || typeof tag !== 'string' || !tag) return false;
  const raw = Buffer.from(tag, 'base64');
  // Buffer.from skips what isn't base64: only a tag that is, through and through.
  if (raw.toString('base64') !== tag || raw.length !== 6) return false;
  return nodeCrypto.timingSafeEqual(raw, authTag(altIrk, identifier));
}

module.exports = { siphash24, authTag, authTagMatches };
