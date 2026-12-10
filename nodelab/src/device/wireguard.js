'use strict';
// WireGuard's side of the loopback: siboot X answers the WireGuard app at
// 127.0.0.1:51820 and hands every IPv4 packet for 10.7.0.1 back to this device
// with its source and destination addresses swapped, ports unchanged. That's
// what LocalDevVPN did inside its own tunnel, and what sing-box's
// `loopback_address` does. WireGuard can't do it alone, so here siboot X plays
// the WireGuard server, as SideStore's em_proxy does. The a-Shell build's
// device/wireguard.py (siboot 2.3.0's), on a dgram socket.
//
// The tunnel is SideStore's own (SideStore.conf: Address 10.7.0.10/24,
// AllowedIPs 10.7.0.1/32, Endpoint 127.0.0.1:51820), with em_proxy's keys, so
// the tunnel a SideStore user has already works too. siboot X's Loopback.conf
// leaves out SideStore's PersistentKeepalive: with nothing to answer, the
// WireGuard app would keep trying every few seconds.
//
// The protocol is the WireGuard paper's (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s,
// no preshared key). siboot X answers handshakes as the responder. It also
// starts one itself when a packet comes for keys it doesn't know (siboot X ran
// again while WireGuard kept its session): the WireGuard app would otherwise
// wait 15 seconds before shaking hands again. Swapping two addresses changes
// neither the IPv4 checksum nor TCP's or UDP's, so a packet goes back as it
// came.
//
// iOS stops Node.js Lab in the background and can take its sockets: the
// socket is made again when it fails. If another app holds the port
// (SideStore, or iLoader X, which answer WireGuard the same way), siboot X
// tries again every few seconds and says so (`status`).

const dgram = require('dgram');
const fs = require('fs');
const path = require('path');
const crypto = require('../crypto');
const { blake2s, hmac } = require('../blake2s');
const { line: log } = require('../log');

const HOST = '127.0.0.1', PORT = 51820;
// em_proxy's keys (SideStore/em_proxy, keys/): siboot X is the server, the
// WireGuard app the client. Public on purpose: the tunnel only ever carries
// this device's own packets, from and to 127.0.0.1.
const SERVER_PRIVATE = Buffer.from('UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=', 'base64');
const CLIENT_PUBLIC = Buffer.from('ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=', 'base64');
// What the WireGuard app imports. The keys are SideStore.conf's.
const CONFIG_NAME = 'Loopback.conf';
const CONFIG = `[Interface]
PrivateKey = AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=
Address = 10.7.0.10/24

[Peer]
PublicKey = kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=
AllowedIPs = 10.7.0.1/32
Endpoint = 127.0.0.1:51820
`;

const CONSTRUCTION = Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s');
const IDENTIFIER = Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com');
const LABEL_MAC1 = Buffer.from('mac1----');
const PSK = Buffer.alloc(32);
const INITIATION = 1, RESPONSE = 2, DATA = 4;
const TAI64_BASE = 0x400000000000000An;

const SESSION_LIFE = 300 * 1000;   // ms: the WireGuard app makes new keys every 2 minutes
const SESSIONS_KEPT = 16;
const INITIATE_EVERY = 2000;       // ms between handshakes siboot X starts itself
const BIND_RETRY = 3000;           // ms between tries while another app holds the port

const hash = (...parts) => blake2s(Buffer.concat(parts));
const mac = (key, data) => blake2s(data, { key, outlen: 16 });

function kdf(key, data, n) {
  const t0 = hmac(key, data);
  const out = [];
  let last = Buffer.alloc(0);
  for (let i = 1; i <= n; i++) {
    last = hmac(t0, Buffer.concat([last, Buffer.from([i])]));
    out.push(last);
  }
  return out;
}

function nonce(counter) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64LE(BigInt(counter), 4);
  return n;
}

const seal = (key, plain, ad) => crypto.chachaSeal(key, nonce(0), plain, ad);
const open = (key, sealed, ad) => crypto.chachaOpen(key, nonce(0), sealed, ad);

/** TAI64N of `now` (ms since the epoch). */
function tai64n(now = Date.now()) {
  const secs = Math.floor(now / 1000);
  const b = Buffer.alloc(12);
  b.writeBigUInt64BE(TAI64_BASE + BigInt(secs), 0);
  b.writeUInt32BE(Math.floor((now - secs * 1000) * 1e6) >>> 0, 8);
  return b;
}

const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);

const C0 = hash(CONSTRUCTION);
const H0 = hash(C0, IDENTIFIER);

/** One set of transport keys, under the index siboot X gave it. */
class Session {
  constructor(peer, sendKey, recvKey) {
    this.peer = peer;
    this.sendKey = sendKey;
    this.recvKey = recvKey;
    this.counter = 0;
    this.created = Date.now();
  }

  /** A transport message for `plain` (an empty Buffer is a keepalive). */
  seal(plain) {
    const n = this.counter++;
    const head = Buffer.alloc(16);
    head[0] = DATA;
    this.peer.copy(head, 4);
    head.writeBigUInt64LE(BigInt(n), 8);
    return Buffer.concat([head, crypto.chachaSeal(this.sendKey, nonce(n), plain)]);
  }

  open(m) {
    return crypto.chachaOpen(this.recvKey, Buffer.concat([Buffer.alloc(4), m.subarray(8, 16)]), m.subarray(16));
  }
}

/** The WireGuard server: `start` binds it, and keeps it bound. */
class Reflector {
  constructor({ host = HOST, port = PORT, privateKey = SERVER_PRIVATE, peer = CLIENT_PUBLIC, bindRetry = BIND_RETRY } = {}) {
    this.host = host;
    this.port = port;
    this.bindRetry = bindRetry;    // ms; tests shorten it
    [this.static, this.staticPublic] = crypto.x25519Private(privateKey);
    this.peer = peer;
    this.staticDh = crypto.x25519Shared(this.static, peer);
    this.mac1In = hash(LABEL_MAC1, this.staticPublic);     // on what comes to siboot X
    this.mac1Out = hash(LABEL_MAC1, peer);                 // on what siboot X sends
    this.hAsResponder = hash(H0, this.staticPublic);
    this.hAsInitiator = hash(H0, peer);
    this.sessions = new Map();     // index (hex) -> Session
    this.pending = null;           // siboot X's own handshake: {index, ck, h, ephemeral, sent}
    this.lastTimestamp = Buffer.alloc(0);
    this.sock = null;
    this.error = null;             // why the port isn't siboot X's
    this.seen = 0;                 // Date.now() of the last packet that decrypted
    this.reflected = 0;
    this.stopped = false;
    this.timer = null;
  }

  // ------------------------------------------------------------ running

  start() {
    this.stopped = false;
    if (!this.sock && !this.timer) this.bind();
    return this;
  }

  /** Lets the port go (the build after an update binds it again). */
  stop() {
    this.stopped = true;
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    this.close();
  }

  later(fn, ms) {
    if (this.stopped || this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; if (!this.stopped) fn(); }, ms);
  }

  /** Binds the port; resolves whether it's siboot X's now. */
  bind() {
    return new Promise(resolve => {
      const s = dgram.createSocket({ type: 'udp4' });
      let bound = false;
      s.on('error', e => {
        if (!bound) {
          try { s.close(); } catch (_) { /* closed */ }
          const why = `${this.host}:${this.port} is taken: ${e.code === 'EADDRINUSE' ? 'Address already in use' : (e.message || e.code)}`;
          if (why !== this.error) log('wireguard: ' + why);
          this.error = why;
          this.later(() => this.bind(), this.bindRetry);
          resolve(false);
          return;
        }
        if (this.stopped || this.sock !== s) return;
        // Back from the background, iOS may have taken the socket.
        log(`wireguard: the socket failed (${e.code || e.message}); making it again`);
        this.close();
        this.later(() => this.bind(), 200);
      });
      s.on('message', (data, rinfo) => {
        try {
          this.handle(data, rinfo);
        } catch (e) {                  // never the socket's end
          log(`wireguard: ${e.name}: ${e.message}`);
        }
      });
      s.bind({ address: this.host, port: this.port, exclusive: true }, () => {
        bound = true;
        if (this.stopped) { try { s.close(); } catch (_) { /* closed */ } resolve(false); return; }
        for (const f of ['setRecvBufferSize', 'setSendBufferSize']) {
          try { s[f](4 << 20); } catch (_) { /* the system's own size */ }
        }
        if (this.error) log(`wireguard: answering at ${this.host}:${this.port}`);
        this.sock = s;
        this.error = null;
        resolve(true);
      });
    });
  }

  close() {
    const s = this.sock;
    this.sock = null;
    if (s) { try { s.close(); } catch (_) { /* closed */ } }
  }

  /** {bound, error, seen}: `seen`, seconds since a WireGuard packet last came in, or null. */
  status() {
    return { bound: this.sock !== null, error: this.error, seen: this.seen ? (Date.now() - this.seen) / 1000 : null };
  }

  send(data, to) {
    const s = this.sock;
    if (!s) return;
    s.send(data, to.port, to.address, e => {
      if (e) log(`wireguard: couldn't answer ${to.address}:${to.port}: ${e.code || e.message}`);
    });
  }

  // ------------------------------------------------------------ messages

  handle(data, from) {
    if (data.length < 4 || data[1] || data[2] || data[3]) return;
    const kind = data[0];
    if (kind === DATA) this.onData(data, from);
    else if (kind === INITIATION && data.length === 148) this.onInitiation(data, from);
    else if (kind === RESPONSE && data.length === 92) this.onResponse(data, from);
    // A cookie reply (the app under load) is passed over: siboot X's next try comes soon enough.
  }

  newIndex() {
    for (;;) {
      const i = crypto.randomBytes(4);
      if (!this.sessions.has(i.toString('hex')) && !(this.pending && this.pending.index.equals(i))) return i;
    }
  }

  keep(index, session) {
    const now = Date.now();
    for (const [k, v] of this.sessions) if (now - v.created > SESSION_LIFE) this.sessions.delete(k);
    while (this.sessions.size >= SESSIONS_KEPT) {
      let oldest = null;
      for (const [k, v] of this.sessions) if (!oldest || v.created < this.sessions.get(oldest).created) oldest = k;
      this.sessions.delete(oldest);
    }
    this.sessions.set(index.toString('hex'), session);
  }

  /** The WireGuard app's handshake: answered, and the keys kept. */
  onInitiation(m, from) {
    if (!same(mac(this.mac1In, m.subarray(0, 116)), m.subarray(116, 132))) return;
    const sender = Buffer.from(m.subarray(4, 8)), eI = m.subarray(8, 40);
    let ck = kdf(C0, eI, 1)[0];
    let h = hash(this.hAsResponder, eI);
    let k;
    [ck, k] = kdf(ck, crypto.x25519Shared(this.static, eI), 2);
    let sI;
    try { sI = open(k, m.subarray(40, 88), h); } catch (e) { return; }
    if (!same(sI, this.peer)) return;
    h = hash(h, m.subarray(40, 88));
    [ck, k] = kdf(ck, this.staticDh, 2);
    let stamp;
    try { stamp = open(k, m.subarray(88, 116), h); } catch (e) { return; }
    h = hash(h, m.subarray(88, 116));
    if (Buffer.compare(stamp, this.lastTimestamp) <= 0) return;     // replayed
    this.lastTimestamp = stamp;

    const [ephemeral, eR] = crypto.x25519Pair();
    ck = kdf(ck, eR, 1)[0];
    h = hash(h, eR);
    ck = kdf(ck, crypto.x25519Shared(ephemeral, eI), 1)[0];
    ck = kdf(ck, crypto.x25519Shared(ephemeral, sI), 1)[0];
    let tau;
    [ck, tau, k] = kdf(ck, PSK, 3);
    h = hash(h, tau);
    const empty = seal(k, Buffer.alloc(0), h);
    const index = this.newIndex();
    let msg = Buffer.concat([Buffer.from([RESPONSE, 0, 0, 0]), index, sender, eR, empty]);
    msg = Buffer.concat([msg, mac(this.mac1Out, msg), Buffer.alloc(16)]);
    const [tRecv, tSend] = kdf(ck, Buffer.alloc(0), 2);
    this.keep(index, new Session(sender, tSend, tRecv));
    this.send(msg, from);
  }

  /** siboot X's own handshake, for a packet under keys it doesn't know. */
  initiate(to) {
    const now = Date.now();
    if (this.pending && now - this.pending.sent < INITIATE_EVERY) return;
    const [ephemeral, eI] = crypto.x25519Pair();
    let ck = kdf(C0, eI, 1)[0];
    let h = hash(this.hAsInitiator, eI);
    let k;
    [ck, k] = kdf(ck, crypto.x25519Shared(ephemeral, this.peer), 2);
    const sealedStatic = seal(k, this.staticPublic, h);
    h = hash(h, sealedStatic);
    [ck, k] = kdf(ck, this.staticDh, 2);
    const stamp = seal(k, tai64n(), h);
    h = hash(h, stamp);
    const index = this.newIndex();
    let msg = Buffer.concat([Buffer.from([INITIATION, 0, 0, 0]), index, eI, sealedStatic, stamp]);
    msg = Buffer.concat([msg, mac(this.mac1Out, msg), Buffer.alloc(16)]);
    this.pending = { index, ck, h, ephemeral, sent: now };
    log("wireguard: a packet under keys siboot X doesn't have; shaking hands again");
    this.send(msg, to);
  }

  /** The answer to siboot X's own handshake: a keepalive confirms the keys. */
  onResponse(m, from) {
    const p = this.pending;
    if (!p || !m.subarray(8, 12).equals(p.index) || !same(mac(this.mac1In, m.subarray(0, 60)), m.subarray(60, 76))) return;
    const eR = m.subarray(12, 44);
    let ck = kdf(p.ck, eR, 1)[0];
    let h = hash(p.h, eR);
    ck = kdf(ck, crypto.x25519Shared(p.ephemeral, eR), 1)[0];
    ck = kdf(ck, crypto.x25519Shared(this.static, eR), 1)[0];
    let tau, k;
    [ck, tau, k] = kdf(ck, PSK, 3);
    h = hash(h, tau);
    try { open(k, m.subarray(44, 60), h); } catch (e) { return; }
    this.pending = null;
    const [tSend, tRecv] = kdf(ck, Buffer.alloc(0), 2);
    const session = new Session(Buffer.from(m.subarray(4, 8)), tSend, tRecv);
    this.keep(p.index, session);
    this.send(session.seal(Buffer.alloc(0)), from);
  }

  onData(m, from) {
    if (m.length < 32) return;
    const session = this.sessions.get(m.subarray(4, 8).toString('hex'));
    if (!session) { this.initiate(from); return; }
    let plain;
    try { plain = session.open(m); } catch (e) { return; }
    this.seen = Date.now();
    if (plain.length < 20 || plain[0] >> 4 !== 4) return;        // a keepalive, or not IPv4
    const p = Buffer.from(plain);
    plain.copy(p, 12, 16, 20);
    plain.copy(p, 16, 12, 16);
    this.reflected++;
    this.send(session.seal(p), from);
  }
}

let reflector = null;

/** The reflector of this run, started once. */
function start() {
  if (!reflector) reflector = new Reflector().start();
  return reflector;
}

function stop() {
  const r = reflector;
  reflector = null;
  if (r) r.stop();
}

/** The reflector's `status`, or null when it isn't running (tests, a computer). */
function status() {
  return reflector ? reflector.status() : null;
}

/** Whether WireGuard brought a packet in the last `within` seconds. */
function recently(within) {
  const s = status();
  return Boolean(s && s.seen !== null && s.seen <= within);
}

/** Loopback.conf in `folder` (the Files app's sibootx folder), for the
 *  WireGuard app to import. Its path. */
function writeConfig(folder) {
  fs.mkdirSync(folder, { recursive: true });
  const file = path.join(folder, CONFIG_NAME);
  fs.writeFileSync(file, CONFIG, 'utf8');
  return file;
}

module.exports = { HOST, PORT, SERVER_PRIVATE, CLIENT_PUBLIC, CONFIG_NAME, CONFIG, C0, H0, BIND_RETRY, Reflector, Session, kdf, tai64n,
  start, stop, status, recently, writeConfig };
