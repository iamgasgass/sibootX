'use strict';
// PKCS#12 (RFC 7292): the .p12 AltStore-family apps sign with (written with
// PBES2: PBKDF2-HMAC-SHA256, AES-256-CBC, MAC HMAC-SHA256, as current OpenSSL
// writes it), and reading one back, in the older encryption too (SHA-1 key
// derivation with Triple DES or RC2, RFC 7292 appendix C, as Keychain Access,
// OpenSSL 1.x and certificate sellers write it). Port of
// ashell/sibootx/sign/p12.py; RC2 is in JavaScript: OpenSSL 3 keeps it in its
// legacy provider, which Node does not load.

const nodeCrypto = require('crypto');
const crypto = require('../crypto');
const der = require('../der');

const ITERATIONS = 2048;
const DATA = '1.2.840.113549.1.7.1';
const ENCRYPTED_DATA = '1.2.840.113549.1.7.6';
const KEY_BAG = '1.2.840.113549.1.12.10.1.1';
const SHROUDED_KEY_BAG = '1.2.840.113549.1.12.10.1.2';
const CERT_BAG = '1.2.840.113549.1.12.10.1.3';
// pkcs-12PbeIds: [cipher, key length]. The RC4 ones (.1, .2) are not used for keys and certificates.
const LEGACY = { '1.2.840.113549.1.12.1.3': ['3des', 24], '1.2.840.113549.1.12.1.4': ['3des', 16],
  '1.2.840.113549.1.12.1.5': ['rc2', 16], '1.2.840.113549.1.12.1.6': ['rc2', 5] };
// The MAC's digest.
const DIGESTS = { '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.4': 'sha224', '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512' };
const PRFS = { '1.2.840.113549.2.7': 'sha1', '1.2.840.113549.2.8': 'sha224', '1.2.840.113549.2.9': 'sha256',
  '1.2.840.113549.2.10': 'sha384', '1.2.840.113549.2.11': 'sha512' };
// PBES2's ciphers: [cipher, key length, IV length].
const CIPHERS = { '2.16.840.1.101.3.4.1.2': ['aes', 16, 16], '2.16.840.1.101.3.4.1.22': ['aes', 24, 16],
  '2.16.840.1.101.3.4.1.42': ['aes', 32, 16], '1.2.840.113549.3.7': ['3des', 24, 8] };
const BLOCK_SIZES = { sha1: 64, sha224: 64, sha256: 64, sha384: 128, sha512: 128 };
const OLD_ENCRYPTION = 'This .p12 uses an encryption siboot X cannot open. Export it again with another tool.';
const NOT_P12 = 'That is not a .p12 file siboot X can read.';
const WRONG_PASSWORD = 'Wrong password for the .p12.';

class P12Error extends Error {}

/** The archive's MAC (or its padding, without one) refuses the password. */
class WrongPassword extends P12Error {
  constructor(message = WRONG_PASSWORD) { super(message); }
}

const bmp = s => Buffer.from(s, 'utf16le').swap16();

/** The password as PKCS#12's key derivation takes it: BMPString with two zero
 * bytes. An empty one may have been written as nothing at all, as OpenSSL
 * does for no password: both are tried. */
function secretsOf(password) {
  const out = [Buffer.concat([bmp(password), Buffer.alloc(2)])];
  if (password === '') out.push(Buffer.alloc(0));
  return out;
}

/** RFC 7292 appendix B.2 key derivation; `secret` from secretsOf. */
function pkcs12Kdf(secret, salt, id, iterations, n, hashName = 'sha256') {
  const v = BLOCK_SIZES[hashName];
  const fill = src => {
    if (!src.length) return Buffer.alloc(0);
    const size = v * Math.ceil(src.length / v);
    const out = Buffer.alloc(size);
    for (let i = 0; i < size; i++) out[i] = src[i % src.length];
    return out;
  };
  const I = Buffer.concat([fill(salt), fill(secret)]);
  const D = Buffer.alloc(v, id);
  const out = [];
  let have = 0;
  while (have < n) {
    let a = nodeCrypto.createHash(hashName).update(D).update(I).digest();
    for (let k = 1; k < iterations; k++) a = nodeCrypto.createHash(hashName).update(a).digest();
    const B = Buffer.alloc(v);
    for (let i = 0; i < v; i++) B[i] = a[i % a.length];
    // Each v-byte block of I becomes (block + B + 1) mod 2^(8v).
    for (let at = 0; at < I.length; at += v) {
      let carry = 1;
      for (let i = v - 1; i >= 0; i--) {
        const s = I[at + i] + B[i] + carry;
        I[at + i] = s & 0xff;
        carry = s >> 8;
      }
    }
    const take = a.subarray(0, Math.min(a.length, n - have));
    out.push(take);
    have += take.length;
  }
  return Buffer.concat(out);
}

// RC2 (RFC 2268), decryption only.
const PITABLE = Buffer.from(
  'd978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32' +
  'bd8f40eb86b77b0bf09521225c6b4e8254d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb626' +
  '6fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed708e8eade8052eef784aa72ac354d6a2a' +
  '961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731' +
  '2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2e' +
  'c5f3db47e5a59c770aa62068fe7fc1ad', 'hex');

/** The 64 words of RC2's expanded key, `bits` its effective key length. */
function rc2Key(key, bits) {
  const t = key.length, t8 = (bits + 7) >> 3;
  const lk = new Uint8Array(128);
  lk.set(key);
  for (let i = t; i < 128; i++) lk[i] = PITABLE[(lk[i - 1] + lk[i - t]) & 255];
  lk[128 - t8] = PITABLE[lk[128 - t8] & (255 % (1 << (8 + bits - 8 * t8)))];
  for (let i = 127 - t8; i >= 0; i--) lk[i] = PITABLE[lk[i + 1] ^ lk[i + t8]];
  const k = new Uint16Array(64);
  for (let i = 0; i < 64; i++) k[i] = lk[2 * i] | (lk[2 * i + 1] << 8);
  return k;
}

const MIX = [[3, 5], [2, 3], [1, 2], [0, 1]];

/** One 8-byte block of `src` at `at`, decrypted into `dst` at `at`. */
function rc2DecryptBlock(k, src, at = 0, dst = Buffer.alloc(8)) {
  const r = [src[at] | (src[at + 1] << 8), src[at + 2] | (src[at + 3] << 8), src[at + 4] | (src[at + 5] << 8), src[at + 6] | (src[at + 7] << 8)];
  let j = 63;
  for (const rounds of [5, -1, 6, -1, 5]) {
    if (rounds < 0) { // one mashing round, reversed
      for (let i = 3; i >= 0; i--) r[i] = (r[i] - k[r[(i + 3) & 3] & 63]) & 0xffff;
      continue;
    }
    for (let n = 0; n < rounds; n++) { // mixing rounds, reversed
      for (const [i, s] of MIX) {
        const x = ((r[i] >>> s) | (r[i] << (16 - s))) & 0xffff;
        const p1 = r[(i + 3) & 3], p2 = r[(i + 2) & 3], p3 = r[(i + 1) & 3];
        r[i] = (x - k[j] - (p1 & p2) - (~p1 & 0xffff & p3)) & 0xffff;
        j -= 1;
      }
    }
  }
  for (let i = 0; i < 4; i++) { dst[at + 2 * i] = r[i] & 0xff; dst[at + 2 * i + 1] = r[i] >>> 8; }
  return dst;
}

function rc2CbcDecrypt(key, bits, iv, data) {
  const k = rc2Key(key, bits);
  const out = Buffer.alloc(data.length);
  let prev = iv;
  for (let at = 0; at + 8 <= data.length; at += 8) {
    rc2DecryptBlock(k, data, at, out);
    for (let i = 0; i < 8; i++) out[at + i] ^= prev[i];
    prev = data.subarray(at, at + 8);
  }
  return out;
}

const contentInfoData = content => der.seq(der.oid(DATA), der.ctx(0, der.octets(content)));

function attributes(localKeyId, name) {
  return der.setOf(der.seq(der.oid('1.2.840.113549.1.9.20'), der.setOf(der.tlv(0x1e, bmp(name)))),
    der.seq(der.oid('1.2.840.113549.1.9.21'), der.setOf(der.octets(localKeyId))));
}

/** The certificate (DER) and its key (a KeyObject) as a .p12 protected by `password`. */
function pkcs12(cert, key, password, name) {
  const attrs = attributes(crypto.sha1(cert), name);
  const certBag = der.seq(der.oid(CERT_BAG),
    der.ctx(0, der.seq(der.oid('1.2.840.113549.1.9.22.1'), der.ctx(0, der.octets(cert)))), attrs);
  const salt = nodeCrypto.randomBytes(16), iv = nodeCrypto.randomBytes(16);
  const aesKey = nodeCrypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, ITERATIONS, 32, 'sha256');
  const sealed = crypto.aesCbc(aesKey, iv, crypto.pkcs7Pad(crypto.rsaToDer(key)), true);
  const pbes2 = der.seq(der.oid('1.2.840.113549.1.5.13'), der.seq(
    der.seq(der.oid('1.2.840.113549.1.5.12'),
      der.seq(der.octets(salt), der.integer(ITERATIONS), der.seq(der.oid('1.2.840.113549.2.9'), der.null()))),
    der.seq(der.oid('2.16.840.1.101.3.4.1.42'), der.octets(iv))));
  const keyBag = der.seq(der.oid(SHROUDED_KEY_BAG), der.ctx(0, der.seq(pbes2, der.octets(sealed))), attrs);
  const authSafe = der.seq(contentInfoData(der.seq(certBag)), contentInfoData(der.seq(keyBag)));
  const macSalt = nodeCrypto.randomBytes(16);
  const macKey = pkcs12Kdf(secretsOf(password)[0], macSalt, 3, ITERATIONS, 32);
  const digest = nodeCrypto.createHmac('sha256', macKey).update(authSafe).digest();
  const macData = der.seq(der.seq(der.seq(der.oid('2.16.840.1.101.3.4.2.1'), der.null()), der.octets(digest)),
    der.octets(macSalt), der.integer(ITERATIONS));
  return der.seq(der.integer(3), contentInfoData(authSafe), macData);
}

const OIDS = {};
const oidRaw = dotted => OIDS[dotted] || (OIDS[dotted] = der.oid(dotted));
const is = (t, dotted) => t.raw.equals(oidRaw(dotted));

/** The parts of a SEQUENCE (or of an explicit [n] wrapper). */
function parts(t) {
  if ((t.tag & 0x20) === 0) throw new P12Error(NOT_P12);
  return der.children(t.content);
}

const first = content => der.read(content)[0];

function oidIn(t, table) {
  for (const dotted of Object.keys(table)) if (is(t, dotted)) return table[dotted];
  return null;
}

function iterationsOf(t) {
  if (t.tag !== 0x02 || t.content.length > 4) throw new P12Error(OLD_ENCRYPTION);
  let n = 0;
  for (const b of t.content) n = n * 256 + b;
  if (!(n > 0 && n <= (1 << 24))) throw new P12Error(OLD_ENCRYPTION);
  return n;
}

/** Decrypted and unpadded; WrongPassword when the padding says so. */
function unseal(cipher, key, iv, data) {
  const block = cipher === 'aes' ? 16 : 8;
  if (!data.length || data.length % block) throw new P12Error(OLD_ENCRYPTION);
  let plain;
  if (cipher === 'aes') plain = crypto.aesCbc(key, iv, data, false);
  else if (cipher === '3des') plain = crypto.des3CbcDecrypt(key, iv, data);
  else plain = rc2CbcDecrypt(key, key.length * 8, iv, data);
  try { return crypto.pkcs7Unpad(plain, block); } catch (e) { throw new WrongPassword(); }
}

/** PBES2 (PBKDF2 with HMAC-SHA1/224/256/384/512; AES-128/192/256-CBC or
 * Triple DES) or PKCS#12's own (SHA-1, Triple DES or RC2). */
function decrypt(algTlv, data, password, secrets) {
  const alg = parts(algTlv);
  const legacy = alg.length ? oidIn(alg[0], LEGACY) : null;
  if (legacy) {
    const params = alg.length > 1 ? parts(alg[1]) : [];
    if (params.length < 2 || params[0].tag !== 0x04) throw new P12Error(OLD_ENCRYPTION);
    const salt = params[0].content, iterations = iterationsOf(params[1]);
    const [cipher, size] = legacy;
    for (let i = 0; i < secrets.length; i++) {
      const key = pkcs12Kdf(secrets[i], salt, 1, iterations, size, 'sha1');
      const iv = pkcs12Kdf(secrets[i], salt, 2, iterations, 8, 'sha1');
      try { return unseal(cipher, key, iv, data); } catch (e) {
        if (!(e instanceof WrongPassword) || i === secrets.length - 1) throw e;
      }
    }
  }
  if (alg.length < 2 || !is(alg[0], '1.2.840.113549.1.5.13')) throw new P12Error(OLD_ENCRYPTION);
  const scheme = parts(alg[1]);
  if (scheme.length < 2) throw new P12Error(OLD_ENCRYPTION);
  const kdf = parts(scheme[0]), enc = parts(scheme[1]);
  if (kdf.length < 2 || !is(kdf[0], '1.2.840.113549.1.5.12') || enc.length < 2) throw new P12Error(OLD_ENCRYPTION);
  const params = parts(kdf[1]);
  if (params.length < 2 || params[0].tag !== 0x04) throw new P12Error(OLD_ENCRYPTION);
  const salt = params[0].content, iterations = iterationsOf(params[1]);
  const prf = params.find(t => t.tag === 0x30);
  let hashName = 'sha1';
  if (prf) { const p = parts(prf); hashName = p.length ? oidIn(p[0], PRFS) : 'sha1'; }
  const cipher = oidIn(enc[0], CIPHERS);
  if (hashName === null || cipher === null || enc[1].tag !== 0x04 || enc[1].content.length !== cipher[2]) throw new P12Error(OLD_ENCRYPTION);
  const key = nodeCrypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, cipher[1], hashName);
  return unseal(cipher[0], key, enc[1].content, data);
}

/** The password's forms the file's MAC takes; WrongPassword when it takes
 * none. A file without a MAC, or with one siboot X does not know, keeps them all. */
function macSecrets(pfx, authSafe, password) {
  const secrets = secretsOf(password);
  if (pfx.length < 3 || pfx[2].tag !== 0x30) return secrets;
  const mac = parts(pfx[2]);
  const info = mac.length && mac[0].tag === 0x30 ? parts(mac[0]) : [];
  const alg = info.length && info[0].tag === 0x30 ? parts(info[0]) : [];
  const hashName = alg.length ? oidIn(alg[0], DIGESTS) : null;
  if (hashName === null || info.length < 2 || mac.length < 2 || mac[1].tag !== 0x04) return secrets;
  const iterations = mac.length > 2 ? iterationsOf(mac[2]) : 1;
  const digest = info[1].content;
  const good = secrets.filter(s => {
    const mine = nodeCrypto.createHmac(hashName, pkcs12Kdf(s, mac[1].content, 3, iterations, digest.length, hashName)).update(authSafe).digest();
    return mine.length === digest.length && nodeCrypto.timingSafeEqual(mine, digest);
  });
  if (!good.length) throw new WrongPassword();
  return good;
}

/** The content of a ContentInfo of type data: [0] { OCTET STRING }. */
function dataContent(info) {
  if (info.length >= 2 && is(info[0], DATA) && info[1].tag === 0xa0) {
    const octets = first(info[1].content);
    if (octets.tag === 0x04) return octets.content;
  }
  throw new P12Error(NOT_P12);
}

/** [certificate DER, RSA KeyObject] a .p12 holds. */
function openP12(p12, password) {
  try { return open(p12, password); } catch (e) {
    if (e instanceof P12Error) throw e;
    throw new P12Error(NOT_P12);
  }
}

/** openP12 with each password in turn until one opens it: [cert, key, the
 * password that did]. Only a wrong password moves on to the next; when every
 * one is wrong, the first refusal is thrown. */
function openP12Trying(p12, passwords) {
  let firstError = null;
  for (const password of passwords) {
    try { const [cert, key] = openP12(p12, password); return [cert, key, password]; } catch (e) {
      if (!(e instanceof WrongPassword)) throw e;
      firstError = firstError || e;
    }
  }
  throw firstError || new WrongPassword();
}

function open(p12, password) {
  const pfx = parts(first(p12));
  if (pfx.length < 2) throw new P12Error(NOT_P12);
  const authSafe = dataContent(parts(pfx[1]));
  const secrets = macSecrets(pfx, authSafe, password);
  const certs = [], keys = [];
  for (const infoTlv of parts(first(authSafe))) {
    const info = parts(infoTlv);
    let bags;
    if (info.length && is(info[0], ENCRYPTED_DATA)) {
      // [0] { EncryptedData { version, { type, algorithm, [0] IMPLICIT content } } }
      if (info.length < 2) throw new P12Error(OLD_ENCRYPTION);
      const encrypted = parts(first(info[1].content));
      if (encrypted.length < 2) throw new P12Error(OLD_ENCRYPTION);
      const content = parts(encrypted[1]);
      if (content.length < 3 || content[2].tag !== 0x80) throw new P12Error(OLD_ENCRYPTION);
      bags = decrypt(content[1], content[2].content, password, secrets);
    } else bags = dataContent(info);
    for (const bagTlv of parts(first(bags))) {
      const bag = parts(bagTlv);
      if (bag.length < 2) continue;
      const kind = bag[0], value = first(bag[1].content);
      if (is(kind, CERT_BAG)) {
        const cert = parts(value);
        if (cert.length > 1) certs.push(first(cert[1].content).content);
      } else if (is(kind, KEY_BAG)) keys.push(value.raw);
      else if (is(kind, SHROUDED_KEY_BAG)) {
        const shrouded = parts(value);
        if (shrouded.length < 2) throw new P12Error(NOT_P12);
        keys.push(decrypt(shrouded[0], shrouded[1].content, password, secrets));
      }
    }
  }
  if (!keys.length) throw new P12Error('The .p12 holds no private key.');
  let key, pub;
  try {
    key = crypto.rsaFromDer(keys[0]);
    if (key.asymmetricKeyType !== 'rsa') throw new Error('not RSA');
    pub = crypto.rsaPublicPkcs1(key);
  } catch (e) { throw new P12Error('Wrong password, or not an RSA key.'); }
  for (const c of certs) {
    try { if (der.certInfo(c).spki.indexOf(pub) >= 0) return [Buffer.from(c), key]; } catch (e) { /* not a certificate */ }
  }
  throw new P12Error('The .p12 holds no certificate for its key.');
}

module.exports = { P12Error, WrongPassword, OLD_ENCRYPTION, NOT_P12, WRONG_PASSWORD, ITERATIONS, pkcs12Kdf, secretsOf,
  rc2Key, rc2DecryptBlock, rc2CbcDecrypt, pkcs12, openP12, openP12Trying };
