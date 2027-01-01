'use strict';
// A RemotePairing record made over a lockdown record's tunnel, as a computer
// makes one over the cable and iLoader X over Direct Connection
// (rust-core/src/direct.rs, `remote_record`): the tunnel's own service for it
// takes a host nobody has paired yet, and since lockdownd trusts the tunnel
// already, this iPhone shows no code. Port of
// ashell/sibootx/device/remote_record.py.
//
// For a pairing file that holds a lockdown record alone, which from iOS 26.4
// on opens Direct Connection only: SideStore, StikDebug and Loopback take a
// RemotePairing record. siboot X's own pairing with Settings needs none of
// this, and is never replaced by it (App.addRemoteRecord).
//
// The messages are those of rppairing.js, as XPC objects instead of frames,
// and pair-setup in the controller's role (M1, M3, M5), the other side of
// pairing/host.js; shapes and order follow jkcoxson/idevice (MIT).

const crypto = require('../crypto');
const srp = require('../srp');
const { line: log } = require('../log');
const identity = require('../pairing/identity');
const opack = require('../pairing/opack');
const tlv8 = require('../pairing/tlv8');
const rppairing = require('./rppairing');
const xpc = require('./xpc');
const { TcpError } = require('./tcp');
const { TimeoutError } = require('../util');

const { NotPaired, VerifyError, at } = rppairing;

const SERVICE = 'com.apple.internal.dt.coredevice.untrusted.tunnelservice';
const ENVELOPE = 'RemotePairing.ControlChannelMessageEnvelope';
const NAME = 'siboot X';
// What an iPhone that shows no code expects.
const CODE = Buffer.from('000000');
const USER = Buffer.from('Pair-Setup');

const isDict = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v);
/** The tunnel's or the service's trouble, as pairing's. */
function failed(e) {
  return e instanceof TcpError || e instanceof xpc.XpcError || e instanceof TimeoutError ? new VerifyError(e.message) : e;
}

/** The control channel over RemoteXPC: bytes go as they are, not in base64. */
class Channel extends rppairing.Control {
  static async connect(conn) {
    const c = new Channel(conn);
    c.toldFailed = false;
    try {
      c.xpc = await xpc.RemoteXpc.connect(conn);
      await c.xpc.recv();       // the service says hello first
    } catch (e) { throw failed(e); }
    return c;
  }

  async sendRaw(message) {
    const value = { message, originatedBy: 'host', sequenceNumber: this.sequence };
    this.sequence++;
    try { await this.xpc.send({ mangledTypeName: ENVELOPE, value }, true); } catch (e) { throw failed(e); }
  }

  sendPlain(value) {
    if (at(value, 'event', '_0', 'pairVerifyFailed')) this.toldFailed = true;
    return super.sendPlain(value);
  }

  async recv() {
    let reply;
    try { reply = await this.xpc.recv(); } catch (e) { throw failed(e); }
    if (!isDict(reply) || !isDict(reply.value)) throw new VerifyError('an answer without a value');
    return reply.value;
  }

  pairingData(data, newSession, kind = 'verifyManualPairing') {
    const told = { data, kind, startNewSession: newSession };
    if (kind !== 'verifyManualPairing') told.sendingHost = NAME;
    return this.sendPlain({ event: { _0: { pairingData: { _0: told } } } });
  }

  async event() {
    const event = at(await this.recv(), 'message', 'plain', '_0', 'event', '_0');
    if (!isDict(event)) throw new VerifyError('an answer without pairing data');
    if ('pairingRejectedWithError' in event) {
      const why = at(event, 'pairingRejectedWithError', 'wrappedError', 'userInfo', 'NSLocalizedDescription');
      throw new VerifyError('this iPhone refused to pair' + (typeof why === 'string' ? ': ' + why : ''));
    }
    return event;
  }

  static tlv(event) {
    const data = at(event, 'pairingData', '_0', 'data');
    if (!Buffer.isBuffer(data)) throw new VerifyError('an answer without pairing data');
    try { return tlv8.decode(data); } catch (e) { throw new VerifyError(e.message); }
  }

  async recvPairingData() { return Channel.tlv(await this.event()); }

  /** The handshake, and the pair-verify an unknown host fails: pair-setup
   *  follows one (idevice's RemotePairingClient.connect). */
  async hello(host) {
    await this.sendPlain({ request: { _0: { handshake: { _0: { hostOptions: { attemptPairVerify: true },
      wireProtocolVersion: new xpc.I64(rppairing.WIRE_VERSION) } } } } });
    if (!rppairing.answersHandshake(await this.recv())) throw new VerifyError("the handshake wasn't answered");
    try { await this.verify(new identity.PairingRecord(host, new identity.Peer())); } catch (e) {
      if (!(e instanceof NotPaired)) throw e;
      if (!this.toldFailed) await this.sendPlain({ event: { _0: { pairVerifyFailed: {} } } });
      return;
    }
    throw new VerifyError('this iPhone knows a host that was just made');
  }

  /** Sends one of pair-setup's messages; what comes back, `state` checked. */
  async step(state, entries) {
    await this.pairingData(tlv8.encode(entries), state === 2, 'setupManualPairing');
    let event = await this.event();
    if ('awaitingUserConsent' in event) {
      log('direct: this iPhone asks whether to trust it');
      event = await this.event();
    }
    const got = Channel.tlv(event);
    if (got[tlv8.ERROR] !== undefined) {
      throw new VerifyError(`this iPhone refused pair-setup's M${state - 1} (error ${got[tlv8.ERROR].toString('hex')})`);
    }
    if (got[tlv8.STATE] !== undefined && !got[tlv8.STATE].equals(Buffer.from([state]))) {
      throw new VerifyError(`pair-setup's M${state} expected`);
    }
    return got;
  }

  /** Pair-setup M1 to M6 as the host `host`: the Peer paired with. */
  async setup(host) {
    const m2 = await this.step(2, [[tlv8.METHOD, Buffer.from([0])], [tlv8.STATE, Buffer.from([1])]]);
    const salt = m2[tlv8.SALT], theirs = m2[tlv8.PUBLIC_KEY];
    if (!salt || !salt.length || !theirs || !theirs.length) throw new VerifyError('M2 without a salt or a public key');
    const client = new srp.Client(srp.PAIR_SETUP);
    let session;
    try { session = client.process(USER, salt, theirs, srp.xWithUser(srp.PAIR_SETUP, salt, USER, CODE)); } catch (e) {
      throw new VerifyError(e.message);
    }
    const m4 = await this.step(4, [[tlv8.STATE, Buffer.from([3])], [tlv8.PUBLIC_KEY, client.public()],
      [tlv8.PROOF, session.clientProof]]);
    if (!srp.same(m4[tlv8.PROOF] || Buffer.alloc(0), session.serverProof)) throw new VerifyError("this iPhone's proof doesn't match");

    const hkdf = what => crypto.hkdfSha512(session.key, Buffer.from(`Pair-Setup-${what}-Salt`), Buffer.from(`Pair-Setup-${what}-Info`));
    const nonce = n => Buffer.from(`\0\0\0\0PS-Msg0${n}`, 'latin1');
    const key = hkdf('Encrypt'), name = Buffer.from(host.identifier);
    const ours = opack.encode({ altIRK: host.altIrk, btAddr: '11:22:33:44:55:66', mac: Buffer.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
      remotepairing_serial_number: 'AAAAAAAAAAAA', accountID: host.identifier, model: identity.MODEL, name: NAME });
    const inner = tlv8.encode([[tlv8.IDENTIFIER, name], [tlv8.PUBLIC_KEY, host.publicKey()],
      [tlv8.SIGNATURE, host.sign(Buffer.concat([hkdf('Controller-Sign'), name, host.publicKey()]))], [tlv8.INFO, ours]]);
    const m6 = await this.step(6, [[tlv8.ENCRYPTED_DATA, crypto.chachaSeal(key, nonce(5), inner)], [tlv8.STATE, Buffer.from([5])]]);
    let device, info;
    try {
      device = tlv8.decode(crypto.chachaOpen(key, nonce(6), m6[tlv8.ENCRYPTED_DATA] || Buffer.alloc(0)));
      info = opack.decode(device[tlv8.INFO] || Buffer.alloc(0));
    } catch (e) { throw new VerifyError(`M6 can't be read (${e.message})`); }
    if (!isDict(info)) info = {};
    const text = k => (typeof info[k] === 'string' ? info[k] : '');
    return new identity.Peer(text('remotepairing_udid'), text('accountID'), text('name'), text('model'),
      Buffer.isBuffer(info.altIRK) ? info.altIRK : Buffer.alloc(0), device[tlv8.PUBLIC_KEY] || Buffer.alloc(0));
  }
}

/** A new RemotePairing record for this iPhone, over `session`: its
 *  PairingRecord. Throws rppairing.VerifyError, or session.OpenError where the
 *  iPhone has no such service. */
async function make(session) {
  const conn = await session.connect([SERVICE]);
  try {
    const channel = await Channel.connect(conn), host = identity.HostIdentity.generate();
    await channel.hello(host);
    const peer = await channel.setup(host);
    // The file's alt_irk is this iPhone's, which says it from others on a network (idevice's RpPairingFile).
    return new identity.PairingRecord(new identity.HostIdentity(host.seed, host.identifier,
      peer.altIrk.length === 16 ? peer.altIrk : host.altIrk), peer);
  } finally { conn.close(); }
}

module.exports = { SERVICE, ENVELOPE, Channel, make };
