'use strict';
// Our long-term host identity and the RemotePairing record: an XML plist with
// public_key, private_key (the 32-byte Ed25519 seed), identifier and alt_irk,
// the layout jkcoxson/idevice reads (StikDebug, SideStore... import it);
// peer_* keys about the paired device are added, readers skip them.

const crypto = require('../crypto');
const plist = require('../plist');
const { siphash24 } = require('./siphash');
const { uuid4 } = require('../util');

const MODEL = 'Mac17,7';
const WIRE_VERSION = 26;
const SERVICE_TYPE = '_remotepairing-pairable-host._tcp';

class HostIdentity {
  constructor(seed, identifier, altIrk) {
    this.seed = seed; this.identifier = identifier; this.altIrk = altIrk; this._public = null;
  }
  static generate() { return new HostIdentity(crypto.randomBytes(32), uuid4(), crypto.randomBytes(16)); }
  publicKey() { if (!this._public) this._public = crypto.ed25519Public(this.seed); return this._public; }
  sign(message) { return crypto.ed25519Sign(this.seed, message); }
  /** SipHash-2-4(altIRK, identifier): the first six bytes of the little-endian result, in reverse order. */
  authTag() {
    const tag = Buffer.alloc(8);
    tag.writeBigUInt64LE(siphash24(this.altIrk, Buffer.from(this.identifier)), 0);
    return Buffer.from([5, 4, 3, 2, 1, 0].map(i => tag[i]));
  }
  /** The TXT keys idevice's pairable host publishes. */
  txt(name) {
    return [['name', name], ['identifier', this.identifier], ['authTag', this.authTag().toString('base64')],
      ['model', MODEL], ['flags', '1'], ['ver', String(WIRE_VERSION)], ['minVer', '17']];
  }
  baseDict() {
    return { public_key: this.publicKey(), private_key: this.seed, identifier: this.identifier, alt_irk: this.altIrk };
  }
  static fromDict(d) {
    if (!d || !Buffer.isBuffer(d.private_key) || typeof d.identifier !== 'string') return null;
    if (d.private_key.length !== 32) return null;
    const irk = Buffer.isBuffer(d.alt_irk) && d.alt_irk.length ? d.alt_irk : crypto.randomBytes(16);
    const id = new HostIdentity(Buffer.from(d.private_key), d.identifier, Buffer.from(irk));
    if (d.public_key !== undefined && d.public_key !== null && !Buffer.from(d.public_key).equals(id.publicKey())) return null;
    return id;
  }
}

class Peer {
  constructor(udid = '', identifier = '', name = '', model = '', altIrk = Buffer.alloc(0), publicKey = Buffer.alloc(0)) {
    this.udid = udid; this.identifier = identifier; this.name = name; this.model = model;
    this.altIrk = altIrk; this.publicKey = publicKey;
  }
}

/** Our host identity and the device it paired with (pairing.plist). */
class PairingRecord {
  // ip: where the device connected from as it paired (flow.run); not kept in the file.
  constructor(host, peer) { this.host = host; this.peer = peer; this.ip = ''; }
  static fromBytes(data) {
    let d;
    try { d = plist.loads(data); } catch (e) { return null; }
    const host = plist.isDict(d) ? HostIdentity.fromDict(d) : null;
    if (!host) return null;
    const text = k => (typeof d[k] === 'string' ? d[k] : '');
    const raw = k => (Buffer.isBuffer(d[k]) ? d[k] : Buffer.alloc(0));
    return new PairingRecord(host, new Peer(text('peer_udid'), text('peer_identifier'), text('peer_name'),
      text('peer_model'), raw('peer_alt_irk'), raw('peer_public_key')));
  }
  toXml() { return recordXml(this.host, this.peer); }
  remoteOnlyXml() { return remoteOnlyXml(this.host); }
}

function recordXml(identity, peer) {
  return plist.dumps(Object.assign(identity.baseDict(), { peer_udid: peer.udid, peer_identifier: peer.identifier,
    peer_name: peer.name, peer_model: peer.model, peer_alt_irk: peer.altIrk, peer_public_key: peer.publicKey }));
}

/** Only the RemotePairing keys: what apps import. */
function remoteOnlyXml(identity) { return plist.dumps(identity.baseDict()); }

module.exports = { MODEL, WIRE_VERSION, SERVICE_TYPE, HostIdentity, Peer, PairingRecord, recordXml, remoteOnlyXml };
