'use strict';
// RemotePairing client: pair-verify with our saved record, then ask the
// device for a TCP tunnel listener. Message shapes and key derivation follow
// jkcoxson/idevice (wire version 19, one sequence counter for plain and
// encrypted messages, the X25519 secret as TLS-PSK).

const crypto = require('../crypto');
const tlv8 = require('../pairing/tlv8');
const sock = require('../sock');
const { pyJson } = require('../util');

const WIRE_VERSION = 19;
// What a dial that got nothing back says: the loopback isn't carrying it.
const NO_ANSWER = 'is the loopback on?';

class VerifyError extends Error {}
/** The device no longer knows this host: pair again. */
class NotPaired extends VerifyError {
  constructor() { super("this device no longer accepts siboot X's pairing; pair again"); }
}
/** Nothing listens on the RemotePairing service's port any more. */
class Refused extends VerifyError {}

function frame(envelope) {
  const body = Buffer.from(pyJson(envelope));
  const len = Buffer.alloc(2); len.writeUInt16BE(body.length, 0);
  return Buffer.concat([Buffer.from('RPPairing'), len, body]);
}

/** The handshake a host opens with. */
function handshake() {
  return { request: { _0: { handshake: { _0: { hostOptions: { attemptPairVerify: true }, wireProtocolVersion: WIRE_VERSION } } } } };
}

function at(value, ...path) {
  for (const p of path) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    value = value[p];
    if (value === undefined) return null;
  }
  return value;
}

/** Whether `reply` is the device's answer to the handshake (not a host's request: our own, come back). */
function answersHandshake(reply) {
  const r = at(reply, 'message', 'plain', '_0', 'response');
  return !!r && typeof r === 'object' && !Array.isArray(r);
}

async function readExact(conn, n, ms) {
  try { return await conn.readExact(n, ms); } catch (e) {
    if (e.code === 'EOF') throw new VerifyError('the device closed the connection');
    throw e;
  }
}

class Control {
  constructor(conn) {
    this.conn = conn;
    this.sequence = 0;
    this.encryptedSequence = 0;
    this.client = this.server = null;
    this.psk = Buffer.alloc(0);
    this.peerInfo = null;
  }
  close() { this.conn.close(); }

  async sendRaw(message) {
    const envelope = { message, originatedBy: 'host', sequenceNumber: this.sequence };
    this.sequence++;
    try { await this.conn.write(frame(envelope)); } catch (e) { throw new VerifyError(e.message); }
  }
  sendPlain(value) { return this.sendRaw({ plain: { _0: value } }); }

  async recv(ms = 30000) {
    try {
      const head = await readExact(this.conn, 11, ms);
      if (head.toString('latin1', 0, 9) !== 'RPPairing') throw new VerifyError('the device did not answer with RPPairing framing');
      return JSON.parse((await readExact(this.conn, head.readUInt16BE(9), ms)).toString('utf8'));
    } catch (e) {
      if (e instanceof VerifyError) throw e;
      throw new VerifyError(e.message);
    }
  }

  pairingData(data, newSession) {
    return this.sendPlain({ event: { _0: { pairingData: { _0: {
      data: data.toString('base64'), kind: 'verifyManualPairing', startNewSession: newSession } } } } });
  }

  async recvPairingData() {
    const reply = await this.recv();
    const data = at(reply, 'message', 'plain', '_0', 'event', '_0', 'pairingData', '_0', 'data');
    if (typeof data !== 'string') throw new VerifyError('no pair-verify data in ' + JSON.stringify(reply).slice(0, 300));
    try { return tlv8.decode(Buffer.from(data, 'base64')); } catch (e) { throw new VerifyError(e.message); }
  }

  /** Throws NotPaired, Refused (nothing listens there) or VerifyError.
   *  `dial`: what connects, in sock.connect's place. */
  static async open(host, port, record, dial = null) {
    let conn;
    try { conn = await (dial || sock.connect)(host, port, 8000); } catch (e) {
      if (e.code === 'ETIMEDOUT') throw new VerifyError(host + ':' + port + ' did not answer (' + NO_ANSWER + ')');
      if (e.code === 'ECONNREFUSED') throw new Refused(host + ':' + port + ' refused');
      throw new VerifyError(host + ':' + port + ': ' + (e.code || e.message) + ' (' + NO_ANSWER + ')');
    }
    const c = new Control(conn);
    try {
      await c.sendPlain(handshake());
      const reply = await c.recv();
      c.peerInfo = at(reply, 'message', 'plain', '_0', 'response', '_1', 'handshake', '_0', 'peerDeviceInfo');
      await c.verify(record);
    } catch (e) {
      c.close();
      throw e;
    }
    return c;
  }

  async verify(record) {
    const [priv, pub] = crypto.x25519Pair();
    await this.pairingData(tlv8.encode([[tlv8.STATE, Buffer.from([1])], [tlv8.PUBLIC_KEY, pub]]), true);
    const m2 = await this.recvPairingData();
    if (m2[tlv8.ERROR] !== undefined) throw new NotPaired();
    const device = m2[tlv8.PUBLIC_KEY];
    if (!device || device.length !== 32) throw new VerifyError('pair-verify M2 without a 32-byte key');
    this.psk = crypto.x25519Shared(priv, device);
    const key = crypto.hkdfSha512(this.psk, Buffer.from('Pair-Verify-Encrypt-Salt'), Buffer.from('Pair-Verify-Encrypt-Info'));
    const identifier = Buffer.from(record.host.identifier);
    const signature = record.host.sign(Buffer.concat([pub, identifier, device]));
    const inner = tlv8.encode([[tlv8.IDENTIFIER, identifier], [tlv8.SIGNATURE, signature]]);
    const sealed = crypto.chachaSeal(key, Buffer.concat([Buffer.alloc(4), Buffer.from('PV-Msg03')]), inner);
    await this.pairingData(tlv8.encode([[tlv8.STATE, Buffer.from([3])], [tlv8.ENCRYPTED_DATA, sealed]]), false);
    const m4 = await this.recvPairingData();
    if (m4[tlv8.ERROR] !== undefined) {
      try { await this.sendPlain({ event: { _0: { pairVerifyFailed: {} } } }); } catch (e) { /* gone */ }
      throw new NotPaired();
    }
    // HKDF without a salt: a zero-filled one of the hash's length.
    this.client = crypto.hkdfSha512(this.psk, Buffer.alloc(64), Buffer.from('ClientEncrypt-main'));
    this.server = crypto.hkdfSha512(this.psk, Buffer.alloc(64), Buffer.from('ServerEncrypt-main'));
  }

  async encrypted(request) {
    if (!this.client) throw new VerifyError('not verified');
    const nonce = Buffer.alloc(12);
    nonce.writeBigUInt64LE(BigInt(this.encryptedSequence), 0);
    const sealed = crypto.chachaSeal(this.client, nonce, Buffer.from(pyJson(request)));
    await this.sendRaw({ streamEncrypted: { _0: sealed.toString('base64') } });
    const reply = await this.recv();
    const data = at(reply, 'message', 'streamEncrypted', '_0');
    if (typeof data !== 'string') throw new VerifyError('no encrypted reply: ' + JSON.stringify(reply).slice(0, 300));
    let opened;
    try { opened = crypto.chachaOpen(this.server, nonce, Buffer.from(data, 'base64')); } catch (e) {
      throw new VerifyError("cannot decrypt the device's reply");
    }
    this.encryptedSequence++;
    const value = JSON.parse(opened.toString('utf8'));
    const answer = at(value, 'response', '_1');
    if (answer === null) throw new VerifyError('the device refused the request: ' + JSON.stringify(value).slice(0, 300));
    return answer;
  }

  async createTcpListener() {
    const reply = await this.encrypted({ request: { _0: { createListener: {
      key: this.psk.toString('base64'), transportProtocolType: 'tcp' } } } });
    const port = parseInt(at(reply, 'createListener', 'port'), 10);
    if (port > 0 && port < 65536) return port;
    throw new VerifyError('no tunnel port in ' + JSON.stringify(reply).slice(0, 300));
  }
}

module.exports = { WIRE_VERSION, NO_ANSWER, VerifyError, NotPaired, Refused, frame, handshake, answersHandshake, at, readExact,
  Control };
