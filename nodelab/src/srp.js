'use strict';
// SRP-6a (RFC 5054 groups), both roles:
// * server, for Apple pair-setup (3072-bit group, SHA-512, user "Pair-Setup");
// * client, for Apple's GrandSlam sign-in (2048-bit group, SHA-256).
// The same conventions as the a-Shell build's srp.py (see there).

const crypto = require('crypto');

const N_2048 = BigInt('0x' +
  'AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050' +
  'A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50' +
  'E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8' +
  '55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B' +
  'CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748' +
  '544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6' +
  'AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6' +
  '94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73');

const N_3072 = BigInt('0x' +
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' +
  '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' +
  '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' +
  '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' +
  '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' +
  '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33' +
  'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' +
  'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' +
  'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' +
  '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF');

function toBig(buf) { return buf.length ? BigInt('0x' + Buffer.from(buf).toString('hex')) : 0n; }
function minimal(v) {
  let hex = v.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}
function bitLength(v) { return v === 0n ? 0 : v.toString(2).length; }

function modPow(base, exp, mod) {
  let result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = result * base % mod;
    exp >>= 1n;
    base = base * base % mod;
  }
  return result;
}

/** Constant-time comparison. */
function same(a, b) { return a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)); }

class Group {
  constructor(n, g, hashName, padGInM1) {
    this.n = n; this.g = g; this.hashName = hashName; this.padGInM1 = padGInM1;
    this.len = Math.ceil(bitLength(n) / 8);
    this.k = this.hn(minimal(n), this.pad(g));
  }
  digest(...parts) {
    const h = crypto.createHash(this.hashName);
    for (const p of parts) h.update(p);
    return h.digest();
  }
  hn(...parts) { return toBig(this.digest(...parts)); }
  pad(v) {
    const m = minimal(v);
    return Buffer.concat([Buffer.alloc(Math.max(0, this.len - m.length)), m]);
  }
  u(a, b) { return this.hn(this.pad(a), this.pad(b)); }
  /** `bBytes` as the peer sent it. */
  m1(user, salt, a, bBytes, key) {
    const g = this.padGInM1 ? this.pad(this.g) : minimal(this.g);
    const hn = this.digest(minimal(this.n)), hg = this.digest(g);
    const xor = Buffer.alloc(hn.length);
    for (let i = 0; i < hn.length; i++) xor[i] = hn[i] ^ hg[i];
    return this.digest(xor, this.digest(user), salt, minimal(a), bBytes, key);
  }
  m2(a, m1, key) { return this.digest(minimal(a), m1, key); }
}

const GRANDSLAM = new Group(N_2048, 2n, 'sha256', true);
const PAIR_SETUP = new Group(N_3072, 5n, 'sha512', false);

/** x = H(s | H(I ":" P)): the pair-setup convention. */
function xWithUser(group, salt, user, password) {
  return group.hn(salt, group.digest(user, Buffer.from(':'), password));
}
/** x = H(s | H(":" P)): GrandSlam leaves the user out of x. */
function xWithoutUser(group, salt, password) {
  return group.hn(salt, group.digest(Buffer.from(':'), password));
}

class Server {
  constructor(group, user, salt, x) {
    this.group = group; this.user = user; this.salt = salt;
    this.v = modPow(group.g, x, group.n);
    for (;;) {
      this.b = toBig(crypto.randomBytes(32));
      this.bigB = (group.k * this.v + modPow(group.g, this.b, group.n)) % group.n;
      // Apple's side expects B to fill the whole group width.
      if (minimal(this.bigB).length === group.len) break;
    }
  }
  public() { return minimal(this.bigB); }
  process(clientPublic) {
    const g = this.group;
    const a = toBig(clientPublic);
    if (a % g.n === 0n) throw new Error('invalid SRP client public value');
    const s = modPow(a * modPow(this.v, g.u(a, this.bigB), g.n) % g.n, this.b, g.n);
    const key = g.digest(minimal(s));
    const m1 = g.m1(this.user, this.salt, a, minimal(this.bigB), key);
    return { key, clientProof: m1, serverProof: g.m2(a, m1, key), premaster: minimal(s) };
  }
}

class Client {
  constructor(group, a) {
    this.group = group;
    for (;;) {
      this.a = a !== undefined ? a : toBig(crypto.randomBytes(32));
      this.bigA = modPow(group.g, this.a, group.n);
      if (a !== undefined || minimal(this.bigA).length === group.len) break;
    }
  }
  public() { return minimal(this.bigA); }
  process(user, salt, serverPublic, x) {
    const g = this.group;
    const bigB = toBig(serverPublic);
    if (bigB % g.n === 0n) throw new Error('invalid SRP server public value');
    const u = g.u(this.bigA, bigB);
    const kv = g.k * modPow(g.g, x, g.n) % g.n;
    const s = modPow((bigB + g.n - kv) % g.n, this.a + u * x, g.n);
    const premaster = minimal(s);
    const key = g.digest(premaster);
    const m1 = g.m1(user, salt, this.bigA, serverPublic, key);
    return { key, clientProof: m1, serverProof: g.m2(this.bigA, m1, key), premaster };
  }
}

module.exports = { N_2048, N_3072, Group, GRANDSLAM, PAIR_SETUP, xWithUser, xWithoutUser, Server, Client, minimal,
  toBig, modPow, same };
