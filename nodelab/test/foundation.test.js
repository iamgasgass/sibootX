'use strict';
// The foundation modules against the a-Shell build's Python (vectors written
// by it into vectors/foundation.json) and against the RFCs.
const test = require('node:test');
const assert = require('assert');
const V = require('./vectors/foundation.json');
const srp = require('../src/srp');
const der = require('../src/der');
const png = require('../src/png');
const opack = require('../src/pairing/opack');
const { siphash24 } = require('../src/pairing/siphash');
const tlv8 = require('../src/pairing/tlv8');
const c = require('../src/crypto');

const h = s => Buffer.from(s, 'hex');

test('SRP GrandSlam client matches Python', () => {
  const v = V.srp;
  const x = srp.xWithoutUser(srp.GRANDSLAM, h(v.salt), Buffer.from('secret'));
  const cl = new srp.Client(srp.GRANDSLAM, srp.toBig(Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1))));
  assert.strictEqual(cl.public().toString('hex'), v.A);
  const s = cl.process(Buffer.from('user@example.com'), h(v.salt), h(v.B), x);
  assert.strictEqual(s.key.toString('hex'), v.key);
  assert.strictEqual(s.clientProof.toString('hex'), v.m1);
  assert.strictEqual(s.serverProof.toString('hex'), v.m2);
  assert.strictEqual(s.premaster.toString('hex'), v.pre);
});

test('SRP pair-setup x and a round trip', () => {
  const x = srp.xWithUser(srp.PAIR_SETUP, h(V.srp.salt), Buffer.from('Pair-Setup'), Buffer.from('123456'));
  assert.strictEqual('0x' + x.toString(16), V.srp_ps_x);
  const server = new srp.Server(srp.PAIR_SETUP, Buffer.from('Pair-Setup'), h(V.srp.salt), x);
  const client = new srp.Client(srp.PAIR_SETUP);
  const cs = client.process(Buffer.from('Pair-Setup'), h(V.srp.salt), server.public(), x);
  const ss = server.process(client.public());
  assert.deepStrictEqual(cs.key, ss.key);
  assert.deepStrictEqual(cs.clientProof, ss.clientProof);
});

test('OPACK matches Python', () => {
  const values = [true, 5, 300, 70000, 2 ** 40, 'hi', 'x'.repeat(40), Buffer.from([1, 2]), [1, 2],
    { a: 1, b: [Buffer.from('zz'), 'q'] }, Array.from({ length: 20 }, (_, i) => i), 1.5];
  values.forEach((v, i) => {
    assert.strictEqual(opack.encode(v).toString('hex'), V.opack[i]);
    assert.deepStrictEqual(opack.decode(h(V.opack[i])), v);
  });
});

test('SipHash matches Python', () => {
  const key = Buffer.from(Array.from({ length: 16 }, (_, i) => i));
  V.siphash.forEach((want, n) => {
    assert.strictEqual(siphash24(key, Buffer.from(Array.from({ length: n }, (_, i) => i))).toString(), want);
  });
});

test('TLV8 matches Python', () => {
  const enc = tlv8.encode([[6, Buffer.from([1])], [5, Buffer.alloc(600)], [1, Buffer.alloc(0)]]);
  assert.strictEqual(enc.toString('hex'), V.tlv8);
  const d = tlv8.decode(enc);
  assert.strictEqual(d[5].length, 600);
});

test('DER matches Python', () => {
  assert.strictEqual(der.integer(2n ** 70n).toString('hex'), V.der[0]);
  assert.strictEqual(der.oid('1.2.840.113549.1.1.11').toString('hex'), V.der[1]);
  assert.strictEqual(der.utcTime(1700000000).toString('hex'), V.der[2]);
  assert.strictEqual(der.seq(der.utf8('é'), der.null()).toString('hex'), V.der[3]);
  const [t] = der.read(der.utcTime(1700000000));
  assert.strictEqual(der.time(t), 1700000000);
});

test('PNG matches Python', () => {
  const rgb = h(V.rgb);
  assert.strictEqual(png.encode(30, 20, rgb).toString('hex'), V.png);
  const [w, hh, back] = png.decode(h(V.png));
  assert.deepStrictEqual([w, hh], [30, 20]);
  assert.deepStrictEqual(back, rgb);
  const [side, sq] = png.square(30, 20, rgb);
  assert.strictEqual(png.resized(side, sq, 7).toString('hex'), V.resized);
  assert.strictEqual(png.resized(side, sq, 40).toString('hex'), V.resized2);
});

test('crypto: X25519, Ed25519, ChaCha20-Poly1305, HKDF, AES', () => {
  // RFC 8032 test 1
  const seed = h('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  assert.strictEqual(c.ed25519Public(seed).toString('hex'), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  assert.ok(c.ed25519Verify(c.ed25519Public(seed), Buffer.from('m'), c.ed25519Sign(seed, Buffer.from('m'))));
  const [a, ap] = c.x25519Pair(), [b, bp] = c.x25519Pair();
  assert.deepStrictEqual(c.x25519Shared(a, bp), c.x25519Shared(b, ap));
  const key = c.randomBytes(32), nonce = c.randomBytes(12);
  const sealed = c.chachaSeal(key, nonce, Buffer.from('hello'), Buffer.from('aad'));
  assert.strictEqual(c.chachaOpen(key, nonce, sealed, Buffer.from('aad')).toString(), 'hello');
  assert.throws(() => c.chachaOpen(key, nonce, sealed, Buffer.from('bad')));
  // RFC 5869 test 1 (SHA-256)
  assert.strictEqual(c.hkdf('sha256', h('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'), h('000102030405060708090a0b0c'),
    h('f0f1f2f3f4f5f6f7f8f9'), 42).toString('hex'),
  '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
  const k = c.randomBytes(16), iv = c.randomBytes(16), data = c.randomBytes(64);
  assert.deepStrictEqual(c.aesCbc(k, iv, c.aesCbc(k, iv, data, true), false), data);
  assert.deepStrictEqual(c.pkcs7Unpad(c.pkcs7Pad(Buffer.from('abc'))), Buffer.from('abc'));
  const g = c.aesGcmSeal(key, nonce, Buffer.from('x'));
  assert.strictEqual(c.aesGcmOpen(key, nonce, g).toString(), 'x');
  const rk = c.rsaGenerate(1024);
  assert.deepStrictEqual(c.rsaToDer(c.rsaFromDer(c.rsaToDer(rk))), c.rsaToDer(rk));
  assert.ok(c.rsaPublicPkcs1(rk).length > 100);
});
