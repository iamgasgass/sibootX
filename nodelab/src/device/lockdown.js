'use strict';
// The lockdown route, for an imported pairing file that holds a lockdown
// record (jitterbugpair, idevice_pair's "Lockdown", pymobiledevice3,
// idevicepair: pairing/imported.js): lockdownd at 10.7.0.1:62078 through the
// loopback, a session in TLS with the record's host certificate, then
// CoreDeviceProxy, whose stream carries the same CDTunnel the RemotePairing
// route opens (session.js). As iLoader X's CoreDeviceProxy route
// (DeviceConnection.connectCoreDeviceProxy, LockdownHeartbeat), on
// jkcoxson/idevice's lockdown, core_device_proxy and heartbeat (MIT), with
// pymobiledevice3's TLS settings. Port of ashell/sibootx/device/lockdown.py
// (siboot 2.4.0).
//
// * lockdownd sees siboot X as a host on the network, as it sees everything
//   the loopback hands back, and closes what such a host starts while nobody
//   answers its heartbeat (a Marco about every 10 s, each answered with a
//   Polo): CoreDeviceProxy hangs up right after TLS, and an open tunnel
//   closes 6-9 s after its heartbeat stops. iOS keeps one heartbeat per
//   pairing and a new one closes what was opened under the one before, so
//   tunnels share one (`acquire`), and JIT starts no second one over RSD on
//   this route (jit.js).
// * From iOS 26.4 on, lockdownd hangs up at the first request on a
//   connection that comes through a loopback VPN, however good the pairing:
//   HungUp. A RemotePairing file is what works there, or this route at the
//   iPhone's own address, without a VPN (direct.js).
//
// Node's own TLS (OpenSSL) speaks lockdownd's: client certificate and key
// from the record, every cipher at security level 0 (older tools signed
// their certificates with SHA-1), the device's certificate not checked.

const crypto = require('crypto');
const tls = require('tls');
const plist = require('../plist');
const sock = require('../sock');
const { line: log } = require('../log');
const { TimeoutError } = require('../util');

const PORT = 62078;
const CORE_DEVICE_PROXY = 'com.apple.internal.devicecompute.CoreDeviceProxy';
const HEARTBEAT = 'com.apple.mobile.heartbeat';
const LABEL = 'sibootx';
// A Marco comes about every 10 s: none for this long, and the heartbeat ended.
const MARCO_WAIT = 45;

class LockdownError extends Error {}
/** lockdownd doesn't know the record: made for another iPhone, or this one
 *  was erased or its computers' trust reset since (InvalidHostID). */
class NotPaired extends LockdownError {}
/** lockdownd closed the connection at its first request, as iOS 26.4 and
 *  later do through the loopback. */
class HungUp extends LockdownError {}
/** Nothing listens on lockdownd's port: on mobile data alone, iOS refuses
 *  every connection the loopback carries. */
class Refused extends LockdownError {}

/** A certificate or key of the record as PEM (some tools write a string). */
function pem(v) {
  if (typeof v === 'string') v = Buffer.from(v);
  if (!Buffer.isBuffer(v) || !v.length) throw new LockdownError("the pairing file's lockdown record is incomplete");
  return Buffer.concat([Buffer.from(v.toString('latin1').trim(), 'latin1'), Buffer.from('\n')]);
}

/** TLS options as lockdownd speaks it, with the record's host certificate and
 *  key (pymobiledevice3's create_ssl_context). Throws LockdownError when they
 *  can't be used. */
function context(record) {
  const cert = pem(record.HostCertificate), key = pem(record.HostPrivateKey);
  let secureContext;
  try {
    secureContext = tls.createSecureContext({ cert, key, ciphers: 'ALL:!aNULL:!eNULL:@SECLEVEL=0', minVersion: 'TLSv1',
      secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT || 0x4 });
  } catch (e) {
    throw new LockdownError("the pairing file's host certificate can't be used (" + e.message + ')');
  }
  return { secureContext, rejectUnauthorized: false, checkServerIdentity: () => undefined };
}

/** A socket for TLS: the Conn's own listeners go, so TLS alone reads it. */
function detach(conn) {
  const s = conn.socket;
  s.removeAllListeners('data');
  s.removeAllListeners('end');
  s.removeAllListeners('close');
  s.removeAllListeners('error');
  return s;
}

async function startTls(conn, ctx, what) {
  try {
    return await sock.connectTls(Object.assign({ socket: detach(conn) }, ctx));
  } catch (e) {
    conn.close();
    throw new LockdownError('TLS with ' + what + ': ' + e.message);
  }
}

/** A connection in lockdown's frames (a u32 BE length, then an XML plist), in
 *  TLS once `tls` was called. */
class Conn {
  constructor(conn) { this.conn = conn; }

  static async dial(host, port, ms = 10000, connect = sock.connect) {
    try {
      return new Conn(await connect(host, port, ms));
    } catch (e) {
      if (e.code === 'ECONNREFUSED' || e.code === 'ECONNRESET') throw new Refused(host + ':' + port + ' refused the connection');
      if (e.code === 'ETIMEDOUT') throw new TimeoutError(host + ':' + port + ' did not answer');
      throw new LockdownError(host + ':' + port + ': ' + e.message);
    }
  }

  async tls(ctx) { this.conn = await startTls(this.conn, ctx, 'lockdownd'); }

  async send(value) {
    const body = plist.dumps(value);
    const n = Buffer.alloc(4); n.writeUInt32BE(body.length, 0);
    await this.conn.write(Buffer.concat([n, body]));
  }

  async recv(ms = 15000) {
    const n = (await this.conn.readExact(4, ms)).readUInt32BE(0);
    if (n === 0 || n > 16 << 20) throw new LockdownError('bad plist length ' + n);
    let d;
    try { d = plist.loads(await this.conn.readExact(n, ms)); } catch (e) {
      if (e instanceof plist.PlistError) throw new LockdownError(e.message);
      throw e;
    }
    if (!plist.isDict(d)) throw new LockdownError('lockdownd answered with a non-dictionary');
    return d;
  }

  async request(value, ms) { await this.send(value); return this.recv(ms); }
  close() { this.conn.close(); }
}

const closedEarly = e => e instanceof sock.ConnError && ['EOF', 'ECONNRESET', 'EPIPE'].includes(e.code);

/** A lockdown session with a pairing file's lockdown record (`record`, a
 *  dictionary). `connect` makes its connections, and its services', in
 *  sock.connect's place (direct.dial). */
class Client {
  constructor(conn, host, record, ctx, connect = sock.connect) {
    this.conn = conn; this.host = host; this.record = record; this.ctx = ctx; this.connect = connect;
  }

  static async open(host, port, record, connect = sock.connect) {
    const ctx = context(record);
    const conn = await Conn.dial(host, port, 10000, connect);
    try {
      let kind;
      try { kind = await conn.request({ Label: LABEL, Request: 'QueryType' }); } catch (e) {
        if (closedEarly(e)) throw new HungUp('lockdownd hung up at the first request (' + e.message + ')');
        if (e instanceof TimeoutError) throw new LockdownError("lockdownd didn't answer");
        throw e;
      }
      if (kind.Type !== 'com.apple.mobile.lockdown') {
        throw new LockdownError(host + ':' + port + " isn't lockdownd (" + JSON.stringify(kind.Type) + ')');
      }
      let reply;
      try {
        reply = await conn.request({ Label: LABEL, Request: 'StartSession', HostID: record.HostID, SystemBUID: record.SystemBUID });
      } catch (e) {
        if (closedEarly(e)) throw new HungUp('lockdownd hung up at StartSession (' + e.message + ')');
        throw e;
      }
      if (reply.Error === 'InvalidHostID') throw new NotPaired("this iPhone doesn't know the pairing file (InvalidHostID)");
      if (reply.Error) throw new LockdownError('lockdownd refused the session: ' + reply.Error);
      if (reply.EnableSessionSSL === true) await conn.tls(ctx);
    } catch (e) {
      conn.close();
      if (e instanceof LockdownError || e instanceof TimeoutError) throw e;
      throw new LockdownError('lockdownd: ' + (e.message || e.name));
    }
    return new Client(conn, host, record, ctx, connect);
  }

  /** [port, in TLS] for the service `name`. */
  async startService(name) {
    let reply;
    try { reply = await this.conn.request({ Label: LABEL, Request: 'StartService', Service: name }); } catch (e) {
      if (e instanceof LockdownError) throw e;
      throw new LockdownError('lockdownd, starting ' + name + ': ' + e.message);
    }
    if (reply.Error) throw new LockdownError("lockdownd didn't start " + name + ': ' + reply.Error);
    const port = reply.Port;
    if (!Number.isInteger(port) || !(port > 0 && port < 65536)) throw new LockdownError('lockdownd started ' + name + ' without a port');
    return [port, reply.EnableServiceSSL === true];
  }

  /** [sock.Conn, in TLS] for the service `name`, connected; the caller starts TLS. */
  async dialService(name, ms = 15000) {
    const [port, inTls] = await this.startService(name);
    try { return [await this.connect(this.host, port, ms), inTls]; } catch (e) {
      throw new LockdownError(name + ' on port ' + port + ': ' + e.message);
    }
  }

  close() { this.conn.close(); }
}

/** A service's stream as tls_psk's reader and writer have it: read() the next
 *  bytes (throws once the stream ends), write(data). In TLS or plain. */
class Stream {
  constructor(conn, inTls) { this.conn = conn; this.tls = inTls; }
  async read(ms) {
    const data = await this.conn.readSome(65536, ms);
    if (!data.length) throw new sock.ConnError('the device closed the tunnel', 'EOF');
    return data;
  }
  write(data) { return this.conn.write(data); }
  close() { this.conn.close(); }
}

// --- the heartbeat ----------------------------------------------------------------

/** lockdownd's heartbeat for one pairing, answered on its own: each Marco gets
 *  a Polo, until `stop` or the iPhone goes to sleep. */
class Heartbeat {
  constructor(conn, key) {
    this.conn = conn; this.key = key; this.users = 1;
    this.answered = false; this.ended = false; this.stopping = false;
    this.waiters = [];
    this.done = this.run();
  }

  static async start(client, key) {
    const [c, inTls] = await client.dialService(HEARTBEAT);
    const conn = new Conn(c);
    try {
      if (inTls) await conn.tls(client.ctx);
    } catch (e) {
      conn.close();
      throw e;
    }
    return new Heartbeat(conn, key);
  }

  answering() { return this.answered && !this.ended && !this.stopping; }

  _answer() {
    this.answered = true;
    for (const w of this.waiters.splice(0)) w(true);
  }

  /** Resolves true once the first Marco is answered, false after `ms`. */
  waitAnswered(ms) {
    if (this.answered) return Promise.resolve(true);
    return new Promise(resolve => {
      const t = setTimeout(() => resolve(false), ms);
      this.waiters.push(v => { clearTimeout(t); resolve(v); });
    });
  }

  async run() {
    try {
      while (!this.stopping) {
        const d = await this.conn.recv(MARCO_WAIT * 1000);
        if (d.Command === 'SleepyTime') { log('lockdown: the iPhone goes to sleep; its heartbeat ends'); return; }
        if ('Interval' in d || d.Command === 'Marco') {
          await this.conn.send({ Command: 'Polo' });
          this._answer();
        }
      }
    } catch (e) {
      if (!this.stopping) {
        log('lockdown: the heartbeat ended (' + (e.message || e.name) + '). iOS closes the tunnel within seconds ' +
          'without it; another app with this pairing file (SideStore, StikDebug) starting its own ends this one');
      }
    } finally {
      this.ended = true;
      for (const w of this.waiters.splice(0)) w(false);
      this.conn.close();
    }
  }

  stop() { this.stopping = true; this.conn.close(); }
}

const beats = new Map();
const keyOf = (host, hostId) => host + '\u0000' + hostId;

/** The heartbeat a new tunnel opens under: the one answering this iPhone for
 *  this pairing already, else a new one, once its first Marco is answered
 *  (iOS sends one at once). null when it doesn't start: the tunnel is tried
 *  without it, and says what fails then. */
async function acquire(client) {
  const key = keyOf(client.host, client.record.HostID);
  let beat = beats.get(key);
  if (beat && beat.answering()) {
    beat.users += 1;
    log('lockdown: this tunnel opens under the heartbeat already answering');
    return beat;
  }
  if (beat) { beat.stop(); beats.delete(key); }
  try {
    beat = await Heartbeat.start(client, key);
  } catch (e) {
    if (!(e instanceof LockdownError) && !(e instanceof sock.ConnError) && !(e instanceof TimeoutError)) throw e;
    log("lockdown: the heartbeat didn't start (" + e.message + '); trying without it');
    return null;
  }
  beats.set(key, beat);
  if (!await beat.waitAnswered(5000)) log('lockdown: no Marco from the iPhone within 5 s; trying anyway');
  return beat;
}

/** Lets go of a heartbeat from `acquire`: stopped with the last tunnel open under it. */
function release(beat) {
  if (!beat) return;
  beat.users -= 1;
  if (beat.users > 0) return;
  if (beats.get(beat.key) === beat) beats.delete(beat.key);
  beat.stop();
}

/** [stream, heartbeat]: CoreDeviceProxy's stream, in TLS when lockdownd says
 *  so, and the heartbeat it is open under (release it once the tunnel
 *  closes). Throws LockdownError (NotPaired, HungUp, Refused among them). */
async function coreDeviceProxy(host, port, record, connect = sock.connect) {
  const client = await Client.open(host, port, record, connect);
  try {
    const beat = await acquire(client);
    try {
      let [conn, inTls] = await client.dialService(CORE_DEVICE_PROXY);
      if (inTls) {
        try {
          conn = await sock.connectTls(Object.assign({ socket: detach(conn) }, client.ctx));
        } catch (e) {
          conn.close();
          throw new LockdownError("CoreDeviceProxy closed the connection (" + e.message + "): nobody answered " +
            "lockdownd's heartbeat, or another app with this pairing file took it");
        }
      }
      return [new Stream(conn, inTls), beat];
    } catch (e) {
      release(beat);
      throw e;
    }
  } finally {
    client.close();
  }
}

module.exports = { PORT, CORE_DEVICE_PROXY, HEARTBEAT, LABEL, MARCO_WAIT, LockdownError, NotPaired, HungUp, Refused,
  pem, context, Conn, Client, Stream, Heartbeat, acquire, release, coreDeviceProxy, beats };
