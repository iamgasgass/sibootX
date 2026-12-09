'use strict';
// TLS 1.2 with a pre-shared key (RFC 4279), the two suites iOS offers on the
// RemotePairing tunnel: TLS_PSK_WITH_AES_256_CBC_SHA384 (0x00AF, preferred)
// and TLS_PSK_WITH_AES_128_CBC_SHA (0x008C). Empty PSK identity; the PSK is
// the X25519 secret from pair-verify. Client side only. Node's own TLS can't
// be given these suites with OpenSSL 3's defaults, so they are done here, as
// in the a-Shell build.

const nodeCrypto = require('crypto');
const crypto = require('../crypto');

const VERSION = Buffer.from([3, 3]);
const CT_CCS = 20, CT_ALERT = 21, CT_HANDSHAKE = 22, CT_DATA = 23;
const MAX_PLAINTEXT = 16384;
// id: [AES key bytes, MAC hash, PRF hash]
const SUITES = { 0x00af: [32, 'sha384', 'sha384'], 0x008c: [16, 'sha1', 'sha256'] };
const ALERTS = { 0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac', 40: 'handshake_failure',
  47: 'illegal_parameter', 51: 'decrypt_error', 70: 'protocol_version', 80: 'internal_error',
  115: 'unknown_psk_identity' };

class TlsError extends Error {}

const hmac = (h, k, d) => nodeCrypto.createHmac(h, k).update(d).digest();
const digestSize = h => nodeCrypto.createHash(h).digest().length;

function pHash(hashName, secret, seed, n) {
  const out = [];
  let len = 0, a = hmac(hashName, secret, seed);
  while (len < n) {
    const block = hmac(hashName, secret, Buffer.concat([a, seed]));
    out.push(block); len += block.length;
    a = hmac(hashName, secret, a);
  }
  return Buffer.concat(out).subarray(0, n);
}

function pskPremaster(psk) {
  const n = Buffer.alloc(2); n.writeUInt16BE(psk.length, 0);
  return Buffer.concat([n, Buffer.alloc(psk.length), n, psk]);
}

function record(kind, body) {
  const h = Buffer.alloc(5); h[0] = kind; VERSION.copy(h, 1); h.writeUInt16BE(body.length, 3);
  return Buffer.concat([h, body]);
}

function handshakeMsg(kind, body) {
  const h = Buffer.alloc(4); h.writeUInt32BE(body.length, 0); h[0] = kind;
  return Buffer.concat([h, body]);
}

function alertText(payload) {
  return 'TLS ' + (ALERTS[payload.length > 1 ? payload[1] : -1] || 'alert') + ' ([' + Array.from(payload).join(', ') + '])';
}

class Keys {
  constructor(suite, macKey, key) {
    [this.keyLen, this.macHash, this.prfHash] = SUITES[suite];
    this.macLen = digestSize(this.macHash);
    this.macKey = macKey; this.key = key; this.seq = 0n;
    this.cipherName = 'aes-' + key.length * 8 + '-cbc';
  }
  mac(kind, plain) {
    const head = Buffer.alloc(13);
    head.writeBigUInt64BE(this.seq, 0); head[8] = kind; VERSION.copy(head, 9); head.writeUInt16BE(plain.length, 11);
    return nodeCrypto.createHmac(this.macHash, this.macKey).update(head).update(plain).digest();
  }
  /** `data` as records of `kind` (MAC-then-encrypt, a random IV each). */
  seal(kind, data) {
    const out = [];
    for (let at = 0; at < data.length || (at === 0 && !data.length); at += MAX_PLAINTEXT) {
      const plain = data.subarray(at, at + MAX_PLAINTEXT);
      const mac = this.mac(kind, plain);
      this.seq++;
      const padded = Math.floor((plain.length + mac.length) / 16) * 16 + 16;
      const pad = padded - plain.length - mac.length;
      const iv = nodeCrypto.randomBytes(16);
      const c = nodeCrypto.createCipheriv(this.cipherName, this.key, iv);
      c.setAutoPadding(false);
      const sealed = Buffer.concat([c.update(plain), c.update(mac), c.update(Buffer.alloc(pad, pad - 1)), c.final()]);
      const h = Buffer.alloc(5); h[0] = kind; VERSION.copy(h, 1); h.writeUInt16BE(16 + padded, 3);
      out.push(h, iv, sealed);
      if (!data.length) break;
    }
    return Buffer.concat(out);
  }
  open(kind, body) {
    if (body.length < 32 || body.length % 16) throw new TlsError('malformed TLS record');
    const data = crypto.aesCbc(this.key, body.subarray(0, 16), body.subarray(16), false);
    const pad = data[data.length - 1] + 1;
    if (pad + this.macLen > data.length) throw new TlsError('bad TLS padding');
    for (let i = data.length - pad; i < data.length; i++) if (data[i] !== pad - 1) throw new TlsError('bad TLS padding');
    const n = data.length - pad - this.macLen;
    const plain = data.subarray(0, n);
    const want = this.mac(kind, plain);
    if (!nodeCrypto.timingSafeEqual(data.subarray(n, n + this.macLen), want)) throw new TlsError('TLS record MAC mismatch');
    this.seq++;
    return plain;
  }
}

/** Records from a Conn. */
class Records {
  constructor(conn) { this.conn = conn; }
  async read(ms) {
    try {
      const head = await this.conn.readExact(5, ms);
      const body = await this.conn.readExact(head.readUInt16BE(3), ms);
      return [head[0], body];
    } catch (e) {
      if (e.name === 'TimeoutError') throw e;
      throw new TlsError(e.code === 'EOF' ? 'the connection closed' : e.message);
    }
  }
}

/** The read half: application data in, as it arrives. */
class TlsReader {
  constructor(records, keys) { this.records = records; this.keys = keys; }
  /** The next non-empty application-data payload. Throws TlsError. */
  async read(ms) {
    for (;;) {
      const [kind, body] = await this.records.read(ms);
      if (kind === CT_ALERT) throw new TlsError(alertText(body));
      if (kind === CT_DATA || kind === CT_HANDSHAKE) {
        const plain = this.keys.open(kind, body);
        if (kind === CT_DATA && plain.length) return plain;
      }
    }
  }
}

/** The write half: application data out. */
class TlsWriter {
  constructor(conn, keys) { this.conn = conn; this.keys = keys; }
  async write(data) {
    try { await this.conn.write(this.keys.seal(CT_DATA, data)); } catch (e) { throw new TlsError(e.message); }
  }
}

/** Runs the handshake on `conn`: [TlsReader, TlsWriter]. Throws TlsError. */
async function connect(conn, psk, ms = 30000) {
  const records = new Records(conn);
  const clientRandom = nodeCrypto.randomBytes(32);
  const hello = handshakeMsg(1, Buffer.concat([VERSION, clientRandom, Buffer.from([0, 0, 4, 0, 0xaf, 0, 0x8c, 1, 0])]));
  const transcript = [hello];
  try { await conn.write(record(CT_HANDSHAKE, hello)); } catch (e) { throw new TlsError(e.message); }
  let serverRandom = null, suite = null, pending = Buffer.alloc(0), done = false;
  while (!done) {
    const [kind, body] = await records.read(ms);
    if (kind === CT_ALERT) throw new TlsError(alertText(body));
    if (kind !== CT_HANDSHAKE) throw new TlsError('unexpected TLS record ' + kind + ' during handshake');
    transcript.push(body);
    pending = Buffer.concat([pending, body]);
    while (pending.length >= 4) {
      const n = pending.readUIntBE(1, 3);
      if (pending.length < 4 + n) break;
      const msg = pending.subarray(0, 4 + n);
      pending = pending.subarray(4 + n);
      if (msg[0] === 2) {
        if (msg.length < 39) throw new TlsError('short ServerHello');
        serverRandom = Buffer.from(msg.subarray(6, 38));
        const at = 39 + msg[38];
        if (msg.length < at + 2) throw new TlsError('short ServerHello');
        suite = msg.readUInt16BE(at);
        if (!SUITES[suite]) throw new TlsError('server chose suite 0x' + suite.toString(16).toUpperCase().padStart(4, '0'));
      } else if (msg[0] === 14) done = true;
    }
  }
  if (!serverRandom || suite === null) throw new TlsError('no ServerHello');
  const [keyLen, macHash, prfHash] = SUITES[suite];
  const prf = (secret, label, seed, n) => pHash(prfHash, secret, Buffer.concat([Buffer.from(label), seed]), n);
  const master = prf(pskPremaster(psk), 'master secret', Buffer.concat([clientRandom, serverRandom]), 48);
  const m = digestSize(macHash);
  const block = prf(master, 'key expansion', Buffer.concat([serverRandom, clientRandom]), 2 * m + 2 * keyLen);
  const client = new Keys(suite, block.subarray(0, m), block.subarray(2 * m, 2 * m + keyLen));
  const server = new Keys(suite, block.subarray(m, 2 * m), block.subarray(2 * m + keyLen, 2 * m + 2 * keyLen));
  const keyExchange = handshakeMsg(16, Buffer.from([0, 0]));
  transcript.push(keyExchange);
  const th = () => nodeCrypto.createHash(prfHash).update(Buffer.concat(transcript)).digest();
  const finished = handshakeMsg(20, prf(master, 'client finished', th(), 12));
  const out = Buffer.concat([record(CT_HANDSHAKE, keyExchange), record(CT_CCS, Buffer.from([1])),
    client.seal(CT_HANDSHAKE, finished)]);
  transcript.push(finished);
  try { await conn.write(out); } catch (e) { throw new TlsError(e.message); }
  for (;;) {
    const [kind, body] = await records.read(ms);
    if (kind === CT_ALERT) throw new TlsError(alertText(body));
    if (kind === CT_CCS) continue;
    if (kind !== CT_HANDSHAKE) throw new TlsError('unexpected TLS record ' + kind + ' before Finished');
    const plain = server.open(kind, body);
    if (plain[0] !== 0x14) continue;
    const expected = prf(master, 'server finished', th(), 12);
    if (plain.length < 16 || !nodeCrypto.timingSafeEqual(plain.subarray(4, 16), expected)) {
      throw new TlsError('server Finished does not verify (wrong key?)');
    }
    break;
  }
  return [new TlsReader(records, server), new TlsWriter(conn, client)];
}

module.exports = { connect, TlsError, Keys, SUITES, pHash, pskPremaster, record, handshakeMsg, alertText };
