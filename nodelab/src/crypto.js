'use strict';
// The cryptography siboot X uses, on Node's own crypto (OpenSSL 3 in
// Node.js Lab's Node 18): no package from npm.

const c = require('crypto');

const PKCS8 = { x25519: '302e020100300506032b656e04220420', ed25519: '302e020100300506032b657004220420' };
const SPKI = { x25519: '302a300506032b656e032100', ed25519: '302a300506032b6570032100' };

function rawPrivate(kind, raw) {
  return c.createPrivateKey({ key: Buffer.concat([Buffer.from(PKCS8[kind], 'hex'), raw]), format: 'der', type: 'pkcs8' });
}
function rawPublic(kind, raw) {
  return c.createPublicKey({ key: Buffer.concat([Buffer.from(SPKI[kind], 'hex'), raw]), format: 'der', type: 'spki' });
}
function publicBytes(key) {
  return c.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);
}

function hmac(hash, key, data) { return c.createHmac(hash, key).update(data).digest(); }
function hash(name, ...parts) {
  const h = c.createHash(name);
  for (const p of parts) h.update(p);
  return h.digest();
}
function sha256(data) { return hash('sha256', data); }
function sha1(data) { return hash('sha1', data); }

function hkdf(hashName, ikm, salt, info, length = 32) {
  const prk = hmac(hashName, salt, ikm);
  const out = [];
  let block = Buffer.alloc(0), n = 0, counter = 1;
  while (n < length) {
    block = hmac(hashName, prk, Buffer.concat([block, info, Buffer.from([counter])]));
    out.push(block);
    n += block.length;
    counter++;
  }
  return Buffer.concat(out).subarray(0, length);
}
function hkdfSha512(ikm, salt, info, length = 32) { return hkdf('sha512', ikm, salt, info, length); }

/** AES-CBC without padding (`data` a whole number of blocks). */
function aesCbc(key, iv, data, encrypt) {
  const name = 'aes-' + key.length * 8 + '-cbc';
  const op = encrypt ? c.createCipheriv(name, key, iv) : c.createDecipheriv(name, key, iv);
  op.setAutoPadding(false);
  return Buffer.concat([op.update(data), op.final()]);
}

/** Triple DES (a 24- or 16-byte key) in CBC, without padding. */
function des3CbcDecrypt(key, iv, data) {
  if (key.length === 16) key = Buffer.concat([key, key.subarray(0, 8)]);
  const d = c.createDecipheriv('des-ede3-cbc', key, iv);
  d.setAutoPadding(false);
  return Buffer.concat([d.update(data), d.final()]);
}

function pkcs7Pad(data, block = 16) {
  const n = block - data.length % block;
  return Buffer.concat([data, Buffer.alloc(n, n)]);
}
function pkcs7Unpad(data, block = 16) {
  const n = data.length ? data[data.length - 1] : 0;
  if (n < 1 || n > block || n > data.length) throw new Error('bad padding');
  for (let i = data.length - n; i < data.length; i++) if (data[i] !== n) throw new Error('bad padding');
  return data.subarray(0, data.length - n);
}

/** `sealed` is ciphertext + 16-byte tag. Throws on a bad tag. */
function aesGcmOpen(key, nonce, sealed, aad = Buffer.alloc(0)) {
  try {
    const d = c.createDecipheriv('aes-' + key.length * 8 + '-gcm', key, nonce);
    d.setAAD(aad);
    d.setAuthTag(sealed.subarray(sealed.length - 16));
    return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
  } catch (e) { throw new Error('authentication failed'); }
}
function aesGcmSeal(key, nonce, plain, aad = Buffer.alloc(0)) {
  const e = c.createCipheriv('aes-' + key.length * 8 + '-gcm', key, nonce);
  e.setAAD(aad);
  return Buffer.concat([e.update(plain), e.final(), e.getAuthTag()]);
}

function chachaSeal(key, nonce, plain, aad = Buffer.alloc(0)) {
  const e = c.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  e.setAAD(aad, { plaintextLength: plain.length });
  return Buffer.concat([e.update(plain), e.final(), e.getAuthTag()]);
}
function chachaOpen(key, nonce, sealed, aad = Buffer.alloc(0)) {
  try {
    if (sealed.length < 16) throw new Error('short');
    const d = c.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    d.setAAD(aad, { plaintextLength: sealed.length - 16 });
    d.setAuthTag(sealed.subarray(sealed.length - 16));
    return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
  } catch (e) { throw new Error('authentication failed'); }
}

function ed25519Public(seed) { return publicBytes(rawPrivate('ed25519', seed)); }
function ed25519Sign(seed, message) { return c.sign(null, message, rawPrivate('ed25519', seed)); }
function ed25519Verify(pub, message, sig) {
  try { return c.verify(null, message, rawPublic('ed25519', pub), sig); } catch (e) { return false; }
}

/** [private key object, its 32-byte public key]. */
function x25519Pair() {
  const { privateKey } = c.generateKeyPairSync('x25519');
  return [privateKey, publicBytes(privateKey)];
}
/** [private key object, its 32-byte public key] for a 32-byte private key. */
function x25519Private(raw) {
  const k = rawPrivate('x25519', raw);
  return [k, publicBytes(k)];
}
function x25519Shared(priv, peerPublic) {
  return c.diffieHellman({ privateKey: priv, publicKey: rawPublic('x25519', peerPublic) });
}

function rsaGenerate(bits = 2048) {
  return c.generateKeyPairSync('rsa', { modulusLength: bits, publicExponent: 65537 }).privateKey;
}
/** rsaGenerate on libuv's thread pool: the seconds a 2048-bit key can take
 *  on an iPhone don't hold up the page and the tunnel (one JavaScript thread). */
function rsaGenerateAsync(bits = 2048) {
  return new Promise((resolve, reject) => {
    c.generateKeyPair('rsa', { modulusLength: bits, publicExponent: 65537 }, (e, publicKey, privateKey) => (
      e ? reject(e) : resolve(privateKey)));
  });
}
/** A PKCS#8 or PKCS#1 DER private key. */
function rsaFromDer(der) {
  try { return c.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }); } catch (e) {
    return c.createPrivateKey({ key: der, format: 'der', type: 'pkcs1' });
  }
}
/** PKCS#8 DER (how siboot X keeps signing-key.der). */
function rsaToDer(key) { return key.export({ format: 'der', type: 'pkcs8' }); }
/** RSAPublicKey DER (what a certificate's SubjectPublicKeyInfo wraps). */
function rsaPublicPkcs1(key) { return c.createPublicKey(key).export({ format: 'der', type: 'pkcs1' }); }
function rsaSignSha256(key, data) { return c.sign('sha256', data, key); }

function randomBytes(n) { return c.randomBytes(n); }
function pbkdf2(hashName, password, salt, iterations, length) {
  return c.pbkdf2Sync(password, salt, iterations, length, hashName);
}
function timingSafeEqual(a, b) { return a.length === b.length && c.timingSafeEqual(a, b); }

module.exports = { hmac, hash, sha256, sha1, hkdf, hkdfSha512, aesCbc, des3CbcDecrypt, pkcs7Pad, pkcs7Unpad,
  aesGcmOpen, aesGcmSeal, chachaSeal, chachaOpen, ed25519Public, ed25519Sign, ed25519Verify, x25519Pair,
  x25519Private, x25519Shared, rsaGenerate, rsaGenerateAsync, rsaFromDer, rsaToDer, rsaPublicPkcs1, rsaSignSha256, randomBytes, pbkdf2,
  timingSafeEqual };
