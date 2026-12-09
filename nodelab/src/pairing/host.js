'use strict';
// The pairable host: the side Settings › Privacy & Security › Developer Mode
// › "Pair with …" dials. The device drives the conversation; we answer the
// handshake and play the accessory (server) role of pair-setup M1-M6. Port of
// ashell/sibootx/pairing/host.py.
//
// Wire: each frame is "RPPairing" + u16 BE length + a JSON envelope
// {"message": {"plain": {"_0": value}}, "originatedBy": "device",
// "sequenceNumber": n}. Pair-setup data travels as base64 TLV8 in
// event._0.pairingData._0.data.

const crypto = require('../crypto');
const srp = require('../srp');
const opack = require('./opack');
const tlv8 = require('./tlv8');
const { MODEL, WIRE_VERSION, Peer } = require('./identity');
const { pyJson } = require('../util');

class PairError extends Error {}
class WrongCode extends PairError {}
class Rejected extends PairError {}
class Protocol extends PairError {}
class VerifyAsked extends PairError {}

const MAGIC = Buffer.from('RPPairing');
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const get = (v, ...keys) => { for (const k of keys) v = isObj(v) ? v[k] : undefined; return v; };

class PairableHost {
  /** `conn`: a sock.Conn (readExact(n, ms), write). */
  constructor(conn, identity, name, log = () => {}, timeoutMs = 300000) {
    this.conn = conn; this.identity = identity; this.name = name; this.log = log;
    this.sequence = 0; this.timeout = timeoutMs;
  }

  async readExact(n) {
    try { return await this.conn.readExact(n, this.timeout); } catch (e) {
      if (e && e.code === 'EOF') throw new PairError('the device closed the connection');
      throw e;
    }
  }

  async send(value) {
    const envelope = { message: { plain: { _0: value } }, originatedBy: 'device', sequenceNumber: this.sequence };
    this.sequence += 1;
    const body = Buffer.from(pyJson(envelope), 'utf8');
    if (body.length > 0xFFFF) throw new Protocol('frame too large');
    const len = Buffer.alloc(2); len.writeUInt16BE(body.length);
    await this.conn.write(Buffer.concat([MAGIC, len, body]));
  }

  async recv() {
    const magic = await this.readExact(9);
    if (!magic.equals(MAGIC)) throw new Protocol('not an RPPairing frame (first bytes ' + magic.toString('hex') + ')');
    const body = await this.readExact((await this.readExact(2)).readUInt16BE(0));
    let v;
    try { v = JSON.parse(body.toString('utf8')).message.plain._0; } catch (e) { v = undefined; }
    if (v === undefined) throw new Protocol('frame without message.plain._0');
    return v;
  }

  async handshake() {
    const handshake = get(await this.recv(), 'request', '_0', 'handshake', '_0');
    if (!isObj(handshake)) throw new Protocol('expected a handshake request');
    this.log('handshake: wire ' + handshake.wireProtocolVersion + ' options ' + JSON.stringify(handshake.hostOptions === undefined ? null : handshake.hostOptions));
    if (get(handshake, 'hostOptions', 'attemptPairVerify') === true) {
      throw new VerifyAsked("the device asked to pair-verify: it holds a pairing with this host's identity " +
        'already, so it will not pair again');
    }
    await this.send({ response: { forRequestIdentifier: 0, _1: { handshake: { _0: {
      wireProtocolVersion: WIRE_VERSION,
      minimumSupportedWireProtocolVersion: 8,
      deviceOptions: { allowsPairSetup: true, allowsPinlessPairing: false, allowsIncomingTunnelConnections: false,
        allowsUpgradeOfLockdownPairings: false, allowsSharingSensitiveInfo: false },
      peerDeviceInfo: { udid: '', deviceKVSIncludesSensitiveInfo: false, identifier: this.identity.identifier,
        name: this.name, model: MODEL },
    } } } } });
  }

  sendTlv(entries) {
    const data = tlv8.encode(entries).toString('base64');
    return this.send({ event: { _0: { pairingData: { _0: { data, startNewSession: false, kind: 'setupManualPairing' } } } } });
  }

  async recvTlv(state) {
    const message = await this.recv();
    const event = get(message, 'event', '_0');
    if (isObj(event)) {
      const data = get(event, 'pairingData', '_0', 'data');
      if (typeof data === 'string') {
        let tlv;
        try {
          // As Python's b64decode: characters outside the alphabet are dropped, padding must add up.
          const clean = data.replace(/[^A-Za-z0-9+/=]/g, '');
          if (clean.length % 4 || /=[^=]/.test(clean)) throw new Error('not base64');
          tlv = tlv8.decode(Buffer.from(clean, 'base64'));
        } catch (e) {
          throw new Protocol('pairing data is not base64 TLV8');
        }
        if (tlv[tlv8.ERROR] !== undefined) throw new Rejected('TLV error ' + tlv[tlv8.ERROR].toString('hex'));
        if (!tlv[tlv8.STATE] || !tlv[tlv8.STATE].equals(Buffer.from([state]))) throw new Protocol('expected pair-setup M' + state);
        this.log('M' + state + ' received');
        return tlv;
      }
      if ('pairingRejectedWithError' in event) throw new Rejected(JSON.stringify(event));
    }
    throw new Protocol('expected pair-setup M' + state + ', got ' + String(JSON.stringify(message)).slice(0, 200));
  }

  /** Runs it all. `issue()` makes the setup code once the device starts
   * pair-setup (M1), which is when Settings asks for it. Resolves to a Peer. */
  async accept(issue) {
    await this.handshake();
    await this.recvTlv(1);
    return this.pairSetup(issue());
  }

  async pairSetup(code) {
    const salt = crypto.randomBytes(16);
    const user = Buffer.from('Pair-Setup');
    const x = srp.xWithUser(srp.PAIR_SETUP, salt, user, Buffer.from(code));
    const server = new srp.Server(srp.PAIR_SETUP, user, salt, x);
    await this.sendTlv([[tlv8.STATE, Buffer.from([2])], [tlv8.SALT, salt], [tlv8.PUBLIC_KEY, server.public()]]);

    const m3 = await this.recvTlv(3);
    if (!m3[tlv8.PUBLIC_KEY] || !m3[tlv8.PROOF]) throw new Protocol('M3 without a public key or proof');
    const session = server.process(m3[tlv8.PUBLIC_KEY]);
    if (!srp.same(m3[tlv8.PROOF], session.clientProof)) {
      await this.sendTlv([[tlv8.STATE, Buffer.from([4])], [tlv8.ERROR, Buffer.from([2])]]);
      throw new WrongCode('the code entered on the device did not match');
    }
    await this.sendTlv([[tlv8.STATE, Buffer.from([4])], [tlv8.PROOF, session.serverProof]]);

    const key = crypto.hkdfSha512(session.key, Buffer.from('Pair-Setup-Encrypt-Salt'), Buffer.from('Pair-Setup-Encrypt-Info'));
    const m5 = await this.recvTlv(5);
    if (!m5[tlv8.ENCRYPTED_DATA]) throw new Protocol('M5 without encrypted data');
    let plain;
    try { plain = crypto.chachaOpen(key, Buffer.from('\0\0\0\0PS-Msg05', 'latin1'), m5[tlv8.ENCRYPTED_DATA]); } catch (e) {
      throw new Protocol('cannot decrypt M5');
    }
    const device = tlv8.decode(plain);
    let info = {};
    try { if (device[tlv8.INFO]) info = opack.decode(device[tlv8.INFO]); } catch (e) {
      this.log('M5 info is not OPACK: ' + e.message);
      info = {};
    }
    if (!isObj(info) || Buffer.isBuffer(info)) info = {};
    const text = k => (typeof info[k] === 'string' ? info[k] : '');
    const irk = info.altIRK;
    const peer = new Peer(text('remotepairing_udid'), text('accountID'), text('name'), text('model'),
      Buffer.isBuffer(irk) ? irk : Buffer.alloc(0), device[tlv8.PUBLIC_KEY] || Buffer.alloc(0));

    const accessoryX = crypto.hkdfSha512(session.key, Buffer.from('Pair-Setup-Accessory-Sign-Salt'),
      Buffer.from('Pair-Setup-Accessory-Sign-Info'));
    const publicKey = this.identity.publicKey();
    const signature = this.identity.sign(Buffer.concat([accessoryX, Buffer.from(this.identity.identifier), publicKey]));
    const ours = opack.encode({
      altIRK: this.identity.altIrk, btAddr: '11:22:33:44:55:66',
      mac: Buffer.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
      remotepairing_serial_number: 'AAAAAAAAAAAA',
      accountID: this.identity.identifier, remotepairing_udid: '',
      model: MODEL, name: this.name });
    const m6 = tlv8.encode([[tlv8.IDENTIFIER, Buffer.from(this.identity.identifier)], [tlv8.PUBLIC_KEY, publicKey],
      [tlv8.SIGNATURE, signature], [tlv8.INFO, ours]]);
    const sealed = crypto.chachaSeal(key, Buffer.from('\0\0\0\0PS-Msg06', 'latin1'), m6);
    await this.sendTlv([[tlv8.ENCRYPTED_DATA, sealed], [tlv8.STATE, Buffer.from([6])]]);
    this.log('M6 sent: paired');
    return peer;
  }
}

module.exports = { PairError, WrongCode, Rejected, Protocol, VerifyAsked, PairableHost };
