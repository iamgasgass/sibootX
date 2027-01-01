'use strict';
// One live connection to this device: control channel + TLS-PSK CDTunnel +
// our TCP stack + RSD service map. The loopback hands every connection for
// 10.7.0.1 back to the device with source and destination swapped, so it
// reaches the device's own RemotePairing service (port 49152, or another
// dynamic port) from outside, as a computer's would. WireGuard does that
// through siboot X's own WireGuard server (wireguard.js), and LocalDevVPN,
// gone from the App Store in December 2026, still does where it's installed.
// The a-Shell build's session.py, in promises.
//
// Wi-Fi and mobile data are read at every check (netinfo.links): on mobile
// data alone the loopback carries the connection but iOS refuses every new
// one, so that is said at once, before any port is knocked on. In Airplane
// Mode the device takes them again, which Mobile Data Mode (app.js,
// mobiledata.js; siboot 2.2.0) has the user turn on. WireGuard stops in
// Airplane Mode (the app pauses with no network), so Mobile Data Mode works
// only through LocalDevVPN.
//
// Another iPhone on the same Wi-Fi (devices.js) is reached at its own address,
// without the loopback: at the address it last answered at, else found on the
// network (`browse`: its `_remotepairing._tcp` service, asked for through the
// Wi-Fi's broadcast address and at every address of the subnet, recognized by
// the authTag its altIRK makes), so an address that changed is found again by
// itself.

const fs = require('fs');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const state = require('../state');
const devices = require('../devices');
const { line: log } = require('../log');
const mdns = require('../pairing/mdns');
const netinfo = require('../pairing/netinfo');
const direct = require('./direct');
const lockdown = require('./lockdown');
const rppairing = require('./rppairing');
const tlsPsk = require('./tls_psk');
const wireguard = require('./wireguard');
const xpc = require('./xpc');
const sock = require('../sock');
const { Reassembler, Stack, TcpError } = require('./tcp');
const { sleep, TimeoutError, pyJson } = require('../util');

const LOOPBACK = '10.7.0.1';

/** Where the loopback finds this iPhone: 10.7.0.1, or Settings' Device IP for a LocalDevVPN whose addresses were
 *  changed. */
const loopbackIp = () => state.settings().device_ip || LOOPBACK;
const PAIRING_PORT = 49152;

// The apps that loop 10.7.0.1 back to this iPhone.
const WIREGUARD = 'WireGuard', LOCALDEVVPN = 'LocalDevVPN';

const NO_VPN = "Loopback isn't on. Turn it on in WireGuard, then try again.";
const NO_ROUTE = 'No connection to the device. Join Wi-Fi and turn on Loopback in WireGuard.';
const WIREGUARD_TAKEN = "WireGuard is on, but another app answers it (SideStore or iLoader X), so siboot X can't. " +
  'Close that app: swipe it away in the App Switcher. Then try again.';
const MOBILE_DATA = "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the " +
  "loopback then. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot X's page.";
const MOBILE_DATA_WIREGUARD = "This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections " +
  "through the loopback then. Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.";
const REFUSED_ON_MOBILE_DATA = 'This iPhone is on mobile data, and iOS keeps its pairing port closed then, so %s:%d ' +
  'refused the connection. Turn on Airplane Mode, keep Loopback on, then try again.';
// Airplane Mode, and no port took the connection: the known ones waited for, then all.
const REFUSED_IN_AIRPLANE_MODE = 'In Airplane Mode the iPhone still refused the connection on its pairing port (%s:%d) ' +
  'and on every other one. Keep Loopback on and try again, or join Wi-Fi.';
// How long a refusal in Airplane Mode is taken for iOS reopening its
// listeners, which it does a moment after the network changes, and how often
// the port is knocked on again meanwhile (ms).
const AIRPLANE_SETTLE = 6000;
const AIRPLANE_KNOCK = 300;
const NO_ANSWER = 'The device stopped answering. Turn Loopback off and on, then try again.';
const NOT_FOUND = "The device's pairing service does not answer. Restart the device, then try again.";
const MOVED = "The device's pairing service moved. Try again.";
const SEARCHING = "Looking for the device's pairing service (%d%%).";
const REMOTE_NEEDS_WIFI = "%s is reached over Wi-Fi: join the Wi-Fi it's on, then try again.";
const REMOTE_NOT_FOUND = "%s doesn't answer on this Wi-Fi. Check that it's on the same Wi-Fi, unlocked, with Developer " +
  'Mode on, or type its address (Settings › Wi-Fi › ⓘ) in Tools › Devices.';
const LOCKDOWN_CLOSED = 'This iPhone hung up on the connection as soon as it opened. From iOS 26.4 on it does that to ' +
  "lockdown pairing files, like this one, when they come through Loopback, so a new one of the same kind won't help. " +
  'A remote pairing file works: on a computer, open idevice_pair, choose “Remote pairing”, click “Create”, then ' +
  '“Save to file…”, and import that file in siboot X.';
const LOCKDOWN_REFUSED = 'lockdownd refused the connection: %s';

class OpenError extends Error {}
/** The loopback doesn't answer, or the iPhone is on mobile data alone: the message says which. */
class NoRoute extends OpenError {}
/** The pairing port refused the dial while this iPhone was on mobile data
 *  alone: Airplane Mode, not another port, is what it takes. */
class RefusedOnMobileData extends NoRoute {}
/** The dynamic ports are being searched: the message says how far. */
class Searching extends OpenError {}
class NotPaired extends OpenError {
  constructor() { super("this device no longer accepts siboot X's pairing; pair again"); }
}
/** lockdownd hung up at once, as iOS 26.4 and later do through the loopback:
 *  a RemotePairing file is what it takes. */
class LockdownClosed extends OpenError {}

/** The host UUID every RemoteXPC handshake presents (fixed per install). */
function hostUuid() {
  const text = state.readText('host-uuid').trim();
  if (/^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$/.test(text)) {
    return Buffer.from(text.replace(/-/g, ''), 'hex');
  }
  const u = crypto.randomUUID();
  try { state.writePrivate(state.path('host-uuid'), u); } catch (e) { /* next time */ }
  return Buffer.from(u.replace(/-/g, ''), 'hex');
}

/** SIBOOTX_DEVICE=host:port points at a mock device in tests. */
function overrideEndpoint() {
  const v = process.env.SIBOOTX_DEVICE || '';
  const at = v.lastIndexOf(':');
  if (at <= 0 || !/^\d+$/.test(v.slice(at + 1))) return null;
  return [v.slice(0, at), parseInt(v.slice(at + 1), 10)];
}

/** Where lockdownd answers, for the lockdown route (a pairing file with a
 *  lockdown record): Tunnel takes it in place of the RemotePairing service's
 *  [host, port]. `direct`: `host` is this iPhone's own address, dialled as
 *  direct.js does. */
class LockdownAt {
  constructor(host, port, direct = false) { this.host = host; this.port = port; this.direct = direct; }
}

/** The RemotePairing service at one of this iPhone's own addresses, without a
 *  VPN (direct_remote.js): dialled as direct.js does, there and on the
 *  tunnel's port. */
class PairingAt {
  constructor(host, port) { this.host = host; this.port = port; }
}
// How long the tunnel's TLS may take there (ms): nothing leaves the iPhone.
const NEAR_TLS_WAIT = 10000;

/** The tunnel's port at this iPhone's own address: dialled again for a second
 *  while nothing listens there yet. */
async function dialNear(host, port) {
  for (let n = 0; n < 5; n++) {
    try { return await direct.dial(host, port, 15000); } catch (e) {
      if (e.code !== 'ECONNREFUSED') throw e;
      await sleep(200);
    }
  }
  return direct.dial(host, port, 15000);
}

/** lockdownd through the loopback, 10.7.0.1:62078 (its port is fixed);
 *  SIBOOTX_LOCKDOWN=host:port points at a mock in tests. */
function lockdownEndpoint() {
  const v = process.env.SIBOOTX_LOCKDOWN || '';
  const at = v.lastIndexOf(':');
  if (at > 0 && /^\d+$/.test(v.slice(at + 1))) return new LockdownAt(v.slice(0, at), parseInt(v.slice(at + 1), 10));
  return new LockdownAt(loopbackIp(), lockdown.PORT);
}

/** Whether a connection to host:P reaches siboot X's own listener on P: the
 *  loopback hands every connection for 10.7.0.1 back to this device with the
 *  addresses swapped and the ports unchanged (LocalDevVPN's
 *  PacketTunnelProvider, read 2026-11-28; siboot X's WireGuard server).
 *  Without it nothing answers. The connection taken has to come from `host`:
 *  on a network whose own 10.7.0.1 answered, nothing reaches the listener. */
function tcpEcho(host, waitSec) {
  return new Promise(resolve => {
    const listener = net.createServer();
    let dial = null, timer = null, done = false;
    const finish = v => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      if (dial) dial.destroy();
      try { listener.close(); } catch (e) { /* closed */ }
      resolve(v);
    };
    listener.on('error', () => finish(false));
    listener.on('connection', c => {
      const from = (c.remoteAddress || '').replace(/^::ffff:/, '');
      c.destroy();
      finish(from === host);
    });
    listener.listen(0, '0.0.0.0', () => {
      const port = listener.address().port;
      dial = net.connect({ host, port });
      dial.on('error', () => finish(false));
      // Connected: the listener's side is taken at once, or within 0.5 s.
      dial.on('connect', () => { if (timer) clearTimeout(timer); timer = setTimeout(() => finish(false), 500); });
      timer = setTimeout(() => finish(false), waitSec * 1000);
    });
  });
}

/** Whether the loopback answers (a connection to 10.7.0.1 comes back).
 *  `quiet`: a miss isn't logged (a popup asks every second). */
async function vpnUp(tries = 2, quiet = false) {
  // Two tries: back in the foreground, the first can go nowhere while the
  // VPN comes back. Through WireGuard the second waits longer: the WireGuard
  // app waits up to 5 s before it shakes hands again with a server that
  // hadn't answered (siboot X not running yet).
  for (let at = 0; at < tries; at++) {
    if (at) await sleep(300);
    const wait = at && (netinfo.discoverVpn() || {}).kind === WIREGUARD ? 5.0 : 0.8;
    if (await module.exports.tcpEcho(loopbackIp(), wait)) return true;
    if (!quiet) log('device: nothing came back from ' + loopbackIp());
  }
  return false;
}

/** Which app the loopback is: WIREGUARD when siboot X's WireGuard server
 *  carried something lately, else by the address the tunnel has
 *  (Loopback.conf's is siboot X's own; LocalDevVPN's are its defaults); null
 *  when it can't be told. */
function loopbackKind() {
  if (wireguard.recently(15)) return WIREGUARD;
  const vpn = netinfo.discoverVpn();
  return vpn ? vpn.kind : null;
}

/** Why the loopback doesn't answer: WIREGUARD_TAKEN when WireGuard is on but
 *  siboot X's server hasn't its port (another app holds it), else NO_VPN. */
function notUpWhy() {
  const held = wireguard.status();
  if (held && held.error && (netinfo.discoverVpn() || {}).kind === WIREGUARD) return WIREGUARD_TAKEN;
  return NO_VPN;
}

/** The selected other iPhone ({udid, name, ip, identifier…}), or null for this one. */
function remote() {
  const udid = devices.current();
  return udid ? devices.find(udid) : null;
}
function remoteName(d) { return (d && d.name) || 'The other iPhone'; }

/** null when the device can be reached through the loopback, else why not:
 *  NO_VPN (WIREGUARD_TAKEN when WireGuard is on but another app holds its
 *  port), or MOBILE_DATA on mobile data without Wi-Fi (the loopback answers
 *  then too, but iOS refuses the dial; MOBILE_DATA_WIREGUARD through
 *  WireGuard, which Mobile Data Mode can't use). With neither Wi-Fi nor
 *  mobile data (Airplane Mode), the loopback alone decides. */
async function route() {
  if (overrideEndpoint()) return null;
  const other = module.exports.remote();
  if (other) {
    // Another iPhone: this one's Wi-Fi is all it takes (no loopback).
    const links = await netinfo.links();
    if (links.known && !links.wifi) {
      log('device: ' + other.udid + ' needs Wi-Fi (' + links.summary() + ')');
      return REMOTE_NEEDS_WIFI.replace('%s', remoteName(other));
    }
    return null;
  }
  if (!await module.exports.vpnUp()) return module.exports.notUpWhy();
  const links = await netinfo.links();
  if (links.mobileOnly) {
    log('device: on mobile data, not Wi-Fi (' + links.summary() + ')');
    return module.exports.loopbackKind() === WIREGUARD ? MOBILE_DATA_WIREGUARD : MOBILE_DATA;
  }
  return null;
}

const ANSWERED = 'answered', CLOSED = 'closed', SILENT = 'silent';
// What `ask` tells apart in a CLOSED: nothing listens there, or it took the
// connection and hung up before it answered.
const REFUSED = 'refused', HUNG_UP = 'hung up';

/** Does `port` answer an RPPairing handshake as the device's RemotePairing service does? */
async function knock(host, port, answerSec) {
  const said = await ask(host, port, answerSec);
  return said === REFUSED || said === HUNG_UP ? CLOSED : said;
}

/** `knock`, with REFUSED and HUNG_UP told apart from the other CLOSED.
 *  `dial`: what connects, in sock.connect's place. */
async function ask(host, port, answerSec, dial = null) {
  let conn;
  try { conn = await (dial || sock.connect)(host, port, 3000); } catch (e) {
    if (e.code === 'ECONNREFUSED') return REFUSED;
    if (e.code === 'ECONNRESET') return HUNG_UP;
    if (dial && e.code !== 'ETIMEDOUT') log(`device: ${host}:${port}: ${e.code || e.message}`);   // what iOS said of a connection to itself
    return SILENT;
  }
  try {
    if (conn.localPort === port) return CLOSED;
    await conn.write(rppairing.frame({ message: { plain: { _0: rppairing.handshake() } }, originatedBy: 'host',
      sequenceNumber: 0 }));
    const head = await conn.readExact(11, answerSec * 1000);
    if (head.toString('latin1', 0, 9) !== 'RPPairing') return CLOSED;
    const reply = JSON.parse((await conn.readExact(head.readUInt16BE(9), answerSec * 1000)).toString('utf8'));
    return rppairing.answersHandshake(reply) ? ANSWERED : CLOSED;
  } catch (e) {
    return ['EOF', 'ECONNRESET', 'EPIPE'].includes(e.code) ? HUNG_UP : CLOSED;
  } finally {
    conn.close();
  }
}

/** An iPhone's pairing service's port when it wasn't 49152: the selected
 *  one's, or `udid`'s ('' is this iPhone). The search names its own, so one
 *  still running when another iPhone was selected keeps to the one it looks
 *  for. */
function savedPort(udid = null) {
  let text = '';
  try { text = fs.readFileSync(devices.path('device-port', udid), 'utf8'); } catch (e) { return null; }
  const p = /^\s*\d+\s*$/.test(text) ? parseInt(text, 10) : NaN;
  return p !== PAIRING_PORT && p > 0 && p < 65536 ? p : null;
}
function savePort(port, udid = null) {
  try { state.writePrivate(devices.path('device-port', udid), String(port)); } catch (e) { /* next time */ }
}
function forgetPort(udid = null) { try { fs.unlinkSync(devices.path('device-port', udid)); } catch (e) { /* none */ } }

const SERVICE = '_remotepairing._tcp.local';
// Every Apple device answers which services it has (DNS-SD's own list), so a
// search says who answered at all: nobody, only this iPhone, or another
// device without the pairing service (browse's LAST).
const SERVICES = '_services._dns-sd._udp.local';
// What the last browse saw: {asked, notSent, own, responders: {address: [service types]}}.
const LAST = {};

/** The ports this device's mDNSResponder gives for its RemotePairing service:
 *  a legacy unicast question to this device's own Wi-Fi address. [] when nothing answers. */
async function advertisedPorts(waitSec = 1.0) {
  const wifi = (await netinfo.discover()).wifi;
  if (!wifi) return [];
  const ports = [], instances = new Set();
  const s = dgram.createSocket('udp4');
  try {
    await new Promise((resolve, reject) => { s.once('error', reject); s.bind(0, '0.0.0.0', resolve); });
    const ask = (n, kind) => {
      const q = Buffer.alloc(4); q.writeUInt16BE(kind, 0); q.writeUInt16BE(1, 2);
      s.send(Buffer.concat([mdns.header(0, 0, 0, 1), mdns.name(n), q]), mdns.PORT, wifi.addr);
    };
    const packets = [];
    let wake = null;
    s.on('message', p => { packets.push(p); if (wake) wake(); });
    s.on('error', () => {});
    ask(SERVICE, mdns.PTR);
    let end = Date.now() + waitSec * 1000, asked = false;
    for (;;) {
      if (!packets.length) {
        const left = end - Date.now();
        if (left <= 0) {
          if (asked || !instances.size) break;
          for (const i of instances) ask(i, mdns.SRV);
          end = Date.now() + waitSec * 1000; asked = true;
          continue;
        }
        await new Promise(r => { const t = setTimeout(r, left); wake = () => { clearTimeout(t); r(); }; });
        wake = null;
        continue;
      }
      let records;
      try { [, , records] = mdns.parse(packets.shift()); } catch (e) { continue; }
      for (const [, ownerRaw, kind, , , rdata, target] of records) {
        const owner = ownerRaw.toLowerCase();
        if (kind === mdns.PTR && owner === SERVICE && target) instances.add(target.toLowerCase());
        else if (kind === mdns.SRV && owner.endsWith('.' + SERVICE) && rdata.length >= 6) {
          const port = rdata.readUInt16BE(4);
          if (port && !ports.includes(port)) ports.push(port);
        }
      }
      if (ports.length) break;
    }
  } catch (e) {
    log('device: mDNS question: ' + (e.code || e.message));
  } finally {
    try { s.close(); } catch (e) { /* closed */ }
  }
  return ports;
}

/** A TXT record's key=value strings, as an object (keys in lower case, the first of each kept). */
function txt(rdata) {
  const out = {};
  let i = 0;
  while (i < rdata.length) {
    const n = rdata[i];
    const entry = rdata.subarray(i + 1, i + 1 + n).toString('utf8');
    i += 1 + n;
    const eq = entry.indexOf('=');
    const k = (eq < 0 ? entry : entry.slice(0, eq)).toLowerCase();
    if (k && !Object.prototype.hasOwnProperty.call(out, k)) out[k] = eq < 0 ? '' : entry.slice(eq + 1);
  }
  return out;
}

/** Every RemotePairing service (`_remotepairing._tcp`) that answers on this
 *  Wi-Fi: [{identifier, authTag, ip, port, instance}], each iPhone once. The
 *  question goes as a legacy unicast one (from a port other than 5353, so each
 *  answers to it) to each address in `ask`, to the Wi-Fi's broadcast address
 *  and to every other address of the subnet one by one (netinfo.subnetHosts):
 *  Node.js Lab can't multicast, and a broadcast it sends may never leave the
 *  iPhone, so an iPhone at an address nobody knew is still asked. An iPhone's
 *  address is its A record's when it gives one, else where its answer came
 *  from. Its identifier and authTag are what its TXT record publishes: the
 *  identifier is opaque, and only the authTag says whose it is
 *  (devices.isAdvertOf). [] without Wi-Fi. */
async function browse(waitSec = 1.5, ask = []) {
  const wifi = (await netinfo.discover()).wifi;
  for (const k of Object.keys(LAST)) delete LAST[k];
  if (!wifi) return [];
  const dests = [];
  const own = wifi.addr || '';
  const sweep = wifi.mask && wifi.addr ? netinfo.subnetHosts(wifi.addr, wifi.mask) : [];
  // This iPhone first: it answers too, which says the question gets out at all.
  for (const ip of [own, ...ask, wifi.broadcast, ...sweep]) if (ip && !dests.includes(ip)) dests.push(ip);
  const responders = {};      // address: the service types it has (what answered at all)
  let unsent = 0;
  const found = new Map();    // instance: {from, port, host, txt}
  const hosts = new Map();    // host name: IPv4
  const entry = (owner, from) => {
    if (!found.has(owner)) found.set(owner, { from, port: 0, host: '', txt: null });
    return found.get(owner);
  };
  const s = dgram.createSocket('udp4');
  try {
    await new Promise((resolve, reject) => { s.once('error', reject); s.bind(0, '0.0.0.0', resolve); });
    try { s.setBroadcast(true); } catch (e) { /* unicast still goes */ }
    const question = (owner, kinds, to, also = []) => {
      const asked = [...kinds.map(k => [owner, k]), ...also];
      const parts = [mdns.header(0, 0, 0, asked.length)];
      for (const [o, k] of asked) {
        const q = Buffer.alloc(4); q.writeUInt16BE(k, 0); q.writeUInt16BE(1, 2);
        parts.push(mdns.name(o), q);
      }
      const packet = Buffer.concat(parts);
      // An address nobody has refuses once its ARP fails: said once.
      let said = false;
      for (const d of to) {
        s.send(packet, mdns.PORT, d, e => {
          if (!e) return;
          unsent++;
          if (!said) { said = true; log('device: mDNS question to ' + d + ': ' + (e.code || e.message) + (to.length > 1 ? ' (and maybe others)' : '')); }
        });
      }
    };
    const packets = [];
    let wake = null;
    s.on('message', (p, rinfo) => { packets.push([p, rinfo.address]); if (wake) wake(); });
    s.on('error', () => {});
    question(SERVICE, [mdns.PTR], dests, [[SERVICES, mdns.PTR]]);
    let end = Date.now() + waitSec * 1000, asked = false;
    for (;;) {
      if (!packets.length) {
        const left = end - Date.now();
        if (left <= 0) {
          const missing = [...found].filter(([, f]) => !f.port || f.txt === null);
          if (asked || !missing.length) break;
          // A PTR answer without its SRV and TXT: asked of the iPhone that answered.
          for (const [instance, f] of missing) question(instance, [mdns.SRV, mdns.TXT], [f.from]);
          end = Date.now() + waitSec * 1000; asked = true;
          continue;
        }
        await new Promise(r => { const t = setTimeout(r, left); wake = () => { clearTimeout(t); r(); }; });
        wake = null;
        continue;
      }
      const [packet, from] = packets.shift();
      let records;
      try { [, , records] = mdns.parse(packet); } catch (e) { continue; }
      const kinds = responders[from] || (responders[from] = []);
      for (const [, ownerRaw, kind, , , rdata, target] of records) {
        const owner = ownerRaw.toLowerCase();
        if (kind === mdns.PTR && owner === SERVICES && target) {
          const t = target.toLowerCase().replace(/\.local$/, '');
          if (!kinds.includes(t)) kinds.push(t);
        } else if (kind === mdns.PTR && owner === SERVICE && target) entry(target.toLowerCase(), from);
        else if (kind === mdns.SRV && owner.endsWith('.' + SERVICE) && rdata.length >= 7) {
          const f = entry(owner, from);
          f.port = rdata.readUInt16BE(4);
          f.host = (target || '').toLowerCase();
        } else if (kind === mdns.TXT && owner.endsWith('.' + SERVICE)) entry(owner, from).txt = txt(rdata);
        else if (kind === mdns.A && rdata.length === 4) {
          // An iPhone may give one for each of its networks.
          const a = [...rdata].join('.');
          if (!hosts.has(owner)) hosts.set(owner, []);
          if (!hosts.get(owner).includes(a)) hosts.get(owner).push(a);
        }
      }
    }
  } catch (e) {
    log('device: mDNS browse: ' + (e.code || e.message));
  } finally {
    try { s.close(); } catch (e) { /* closed */ }
  }
  Object.assign(LAST, { asked: dests.length, notSent: unsent, own, responders });
  log(`device: mDNS: asked ${dests.length} address${dests.length === 1 ? '' : 'es'} (${unsent} not sent); ${whoAnswered(responders, own)}`);
  const out = [], seen = new Set();
  for (const instance of [...found.keys()].sort()) {
    const f = found.get(instance);
    const identifier = (f.txt || {}).identifier || '';
    const ip = onWifi(hosts.get(f.host) || [], wifi, f.from);
    const key = identifier || ip;
    if (!f.port || seen.has(key)) continue;
    seen.add(key);
    out.push({ identifier, authTag: (f.txt || {}).authtag || '', ip, port: f.port, instance });
  }
  return out;
}

/** The log's line of who answered a browse, and with which services. */
function whoAnswered(responders, own) {
  const addrs = Object.keys(responders);
  if (!addrs.length) return 'nothing answered';
  addrs.sort((a, b) => (a !== own) - (b !== own) || (a < b ? -1 : a > b ? 1 : 0));
  const parts = addrs.map(a => {
    const k = responders[a];
    return `${a}${a === own ? ' (this iPhone)' : ''}: ${k.length ? k.slice(0, 8).join(', ') + (k.length > 8 ? ' …' : '') : 'no services'}`;
  });
  return `answers from ${addrs.length}: ${parts.join('; ')}`;
}

/** find_devices' answer when no other iPhone's pairing service answered, from what browse saw (LAST). */
function whyNone(last, ownAddresses, app) {
  const responders = last.responders || {};
  const others = Object.keys(responders).filter(a => !ownAddresses.has(a));
  if ((last.notSent || 0) > Math.floor((last.asked || 0) / 2)) {
    return 'Most of this Wi-Fi wasn’t asked: iOS holds back for about 20 seconds an address that didn’t answer. ' +
      'Look again in 30 seconds, with the other iPhone unlocked.';
  }
  if (!Object.keys(responders).length) {
    return 'Nothing on this Wi-Fi answered, not even this iPhone: the question didn’t get out. ' +
      `Check Settings › Privacy & Security › Local Network › ${app}, then look again.`;
  }
  if (!others.length) {
    return 'Only this iPhone answered. The other iPhone didn’t: keep its screen on and unlocked while you look, ' +
      'on this Wi-Fi (Settings › Wi-Fi), then look again in 30 seconds. ' + PAIR_ANYWAY;
  }
  const apple = others.filter(a => looksApple(responders[a]));
  if (!apple.length) {
    return `The other iPhone didn’t answer: only ${listed(others)} did, and ${others.length === 1 ? 'it isn’t' : 'none is'} ` +
      'an iPhone. Keep the other iPhone’s screen on and unlocked while you look (a locked iPhone goes quiet on ' +
      'Wi-Fi), then look again in 30 seconds. ' + PAIR_ANYWAY;
  }
  return `${listed(apple)} answered without an iPhone’s pairing service: on the other iPhone, turn on Developer Mode ` +
    '(Settings › Privacy & Security), unlock it, then look again. ' + PAIR_ANYWAY;
}

/** What any iPhone, iPad or Mac lists among its services (a Chromecast, a
 *  printer or a Matter device lists none of these); a device that lists none
 *  at all may be an iPhone too. */
const APPLE_SERVICES = ['_remotepairing', '_companion-link._tcp', '_rdlink._tcp', '_airplay._tcp', '_raop._tcp',
  '_device-info._tcp', '_sleep-proxy._udp', '_airdrop._tcp', '_homekit._tcp', '_touch-able._tcp',
  '_mediaremotetv._tcp', '_apple-'];
const PAIR_ANYWAY = 'Or use Pair another iPhone: the other iPhone finds this one even when it doesn’t answer here.';

/** Whether a device that answered, with these service types, may be an iPhone: one of Apple's, or none listed. */
function looksApple(kinds) {
  return !kinds || !kinds.length || kinds.some(k => APPLE_SERVICES.some(a => k.startsWith(a)));
}

/** Up to three addresses, for an answer. */
function listed(addrs) {
  const a = [...addrs].sort();
  return a.slice(0, 3).join(', ') + (a.length > 3 ? ` and ${a.length - 3} more` : '');
}

/** Of an iPhone's A records, where its answer came from when it's one of
 *  them (it gets through from there), else the one on this Wi-Fi's subnet
 *  (a Personal Hotspot's or a cable's address doesn't reach it from here),
 *  else where its answer came from. Never this iPhone's own address: it
 *  answers the question too, and when its A records were taken for the
 *  other iPhone's, the other iPhone was given this one's address and left
 *  out as this iPhone. */
function onWifi(addrs, wifi, sender) {
  const num = a => a.split('.').reduce((n, x) => n * 256 + Number(x), 0);
  const ok = a => typeof a === 'string' && /^\d{1,3}(\.\d{1,3}){3}$/.test(a) && a.split('.').every(x => Number(x) < 256);
  const own = (wifi && wifi.addr) || '';
  if (addrs.includes(sender) && sender !== own) return sender;
  const mask = wifi && ok(wifi.mask) && ok(wifi.addr) ? num(wifi.mask) : null;
  for (const a of addrs) {
    if (!devices.validIpv4(a) || a === own) continue;
    if (mask === null) return a;
    // Unsigned 32-bit arithmetic: & in JavaScript is signed.
    if (((num(a) & mask) >>> 0) === ((num(wifi.addr) & mask) >>> 0)) return a;
  }
  return sender;
}

/** This iPhone's own IPv4 addresses (an answer from one is its own). */
async function ownAddresses() {
  try { return new Set((await netinfo.discover()).inets.map(([, a]) => a)); } catch (e) { return new Set(); }
}

/** Where another iPhone's RemotePairing service is on this Wi-Fi now, by its
 *  authTag (devices.isAdvertOf), leaving out the [ip, port] in `tried`
 *  (each knocked here is added): the address and port found are kept. null
 *  when it doesn't answer, or nothing says which service is its own (no
 *  altIRK nor identifier). */
async function onNetwork(other, tried = []) {
  if (!(devices.altIrk(other).length || other.identifier)) return null;
  const udid = other.udid, ip = other.ip || '';
  const was = (h, p) => tried.some(([a, b]) => a === h && b === p);
  for (const svc of await module.exports.browse(1.5, ip ? [ip] : [])) {
    if (!devices.isAdvertOf(other, svc) || was(svc.ip, svc.port)) continue;
    if (await module.exports.knock(svc.ip, svc.port, 5) === ANSWERED) {
      log('device: ' + udid + ' answers at ' + svc.ip + ':' + svc.port + ' (mDNS)');
      if (svc.ip !== ip && devices.validIpv4(svc.ip)) devices.noteIp(udid, svc.ip, 'network');
      if (svc.port !== PAIRING_PORT) savePort(svc.port, udid); else forgetPort(udid);
      try { devices.remember(udid, { seen: Math.floor(Date.now() / 1000) }); } catch (e) { /* kept next time */ }
      return [svc.ip, svc.port];
    }
    tried.push([svc.ip, svc.port]);
  }
  return null;
}

/** Where the RemotePairing service answers, looked for once for everyone who
 *  asks meanwhile. `other`: another iPhone, looked for at its own address (findRemote). */
class Search {
  constructor(other = null) {
    this.other = other;
    this.udid = other ? other.udid : '';
    this.pct = null;
    this.result = this.error = null;
    this.promise = this.run();
    this.done = false;
  }
  async run() {
    try { this.result = await this.find(); } catch (e) {
      this.error = e instanceof OpenError ? e : new OpenError('looking for the pairing service: ' + e.message);
    } finally { this.done = true; }
  }
  async find() {
    if (this.other) return this.findRemote(this.other);
    const saved = savedPort('');
    const known = [saved, PAIRING_PORT].filter(Boolean);
    const answered = port => {
      if (port === PAIRING_PORT && saved) forgetPort('');
      return [loopbackIp(), port];
    };
    const begun = Date.now();
    let silent, links = null, looked = 0;
    for (let round = 1; ; round++) {
      silent = false;
      for (const port of known) {
        const k = await module.exports.knock(loopbackIp(), port, 5);
        if (k === ANSWERED) {
          if (round > 1) log('device: ' + port + ' answers in Airplane Mode after ' + ((Date.now() - begun) / 1000).toFixed(1) + ' s');
          return answered(port);
        }
        if (k === SILENT) { silent = true; break; }
        if (round > 1) continue;
        log('device: port ' + port + ' refused');
        links = await this.notOnMobileData(port);
        looked = Date.now();
      }
      // The network again every other second: with no pdp_ip0 to read, that
      // asks the internet, which can take longer than a knock.
      if (!links || Date.now() - looked >= 2000) { links = await this.notOnMobileData(known[0]); looked = Date.now(); }
      // In Airplane Mode a refusal just after it came on is iOS still
      // reopening its listener, and silence the loopback reconnecting: the
      // search below would only find every other port refusing.
      if (!links.offline || Date.now() - begun >= AIRPLANE_SETTLE) break;
      if (round === 1) log('device: in Airplane Mode; knocking again for up to ' + AIRPLANE_SETTLE / 1000 + ' s');
      await sleep(AIRPLANE_KNOCK);
    }
    if (silent) throw new NoRoute(NO_ROUTE);
    const airplane = links.offline, tried = [...known];
    for (const port of await advertisedPorts()) {
      if (!tried.includes(port) && await knock(loopbackIp(), port, 5) === ANSWERED) {
        log('device: the pairing service answers on ' + port + ' (mDNS)');
        savePort(port, '');
        return [loopbackIp(), port];
      }
      tried.push(port);
    }
    log('device: ' + PAIRING_PORT + ' is not the pairing service; searching the other dynamic ports');
    const started = Date.now();
    const ports = [];
    for (let p = PAIRING_PORT + 1; p < 65536; p++) if (p !== 62078 && !tried.includes(p)) ports.push(p);
    this.pct = 0;
    // In Airplane Mode the known ports, which aren't among the searched, are
    // knocked on every second too: one that answers ends the search, as
    // mobile data coming back does.
    const stop = { on: false };
    const swept = module.exports.sweep(ports, pct => { this.pct = pct; }, 64, 250, 2.0, null, stop);
    let found;
    try {
      found = await (airplane ? Promise.race([swept, this.watch(known, stop)]) : swept);
    } finally {
      stop.on = true;
      swept.catch(() => {});
    }
    if (known.includes(found)) {
      log('device: ' + found + ' answers in Airplane Mode, ' + Math.round((Date.now() - started) / 1000) + ' s into the search');
      return answered(found);
    }
    log('device: searched ' + ports.length + ' ports in ' + Math.round((Date.now() - started) / 1000) + ' s');
    if (found === null) {
      throw new OpenError(airplane ? REFUSED_IN_AIRPLANE_MODE.replace('%s', loopbackIp()).replace('%d', known[0]) : NOT_FOUND);
    }
    log('device: the pairing service answers on ' + found);
    savePort(found, '');
    return [loopbackIp(), found];
  }

  /** The network now, after `port` didn't answer. On mobile data alone every
   *  port refuses (`route` says so first, but mobile data can come back while
   *  the dial waits): Airplane Mode, not the other ports, is what it takes
   *  (siboot 2.2.0). */
  async notOnMobileData(port) {
    const links = await netinfo.links();
    if (links.mobileOnly) {
      log('device: on mobile data, not Wi-Fi (' + links.summary() + '): not searching the other ports');
      throw new RefusedOnMobileData(REFUSED_ON_MOBILE_DATA.replace('%s', loopbackIp()).replace('%d', port));
    }
    return links;
  }

  /** The first of the `known` ports to answer, until `stop.on`; throws once mobile data is back. */
  async watch(known, stop) {
    for (;;) {
      await sleep(1000);
      if (stop.on) return null;
      for (const port of known) {
        const k = await module.exports.knock(loopbackIp(), port, 2);
        if (k === ANSWERED) return port;
        if (k === SILENT) break;
      }
      if (stop.on) return null;
      await this.notOnMobileData(known[0]);
    }
  }

  /** Another iPhone's pairing service: at the address it last answered at
   *  (its saved port, then 49152), else wherever the network says it is now
   *  (the address is kept: a changed one is found again by itself), else the
   *  other dynamic ports at the address it has when it answers there at all.
   *  It's recognized there by the authTag its altIRK makes
   *  (devices.isAdvertOf). */
  async findRemote(other) {
    const name = remoteName(other), udid = other.udid;
    const ip = other.ip || '';
    const tried = [];
    let reachable = false;
    const was = (h, p) => tried.some(([a, b]) => a === h && b === p);
    const seen = () => { try { devices.remember(udid, { seen: Math.floor(Date.now() / 1000) }); } catch (e) { /* kept next time */ } };
    if (ip) {
      const saved = savedPort(udid);
      for (const port of [saved, PAIRING_PORT].filter(Boolean)) {
        const k = await module.exports.knock(ip, port, 5);
        if (k === ANSWERED) {
          if (port === PAIRING_PORT && saved) forgetPort(udid);
          seen();
          return [ip, port];
        }
        reachable = reachable || k === CLOSED;
        tried.push([ip, port]);
      }
      log('device: ' + udid + " doesn't answer at " + ip + '; looking for it on the network');
    }
    const at = await module.exports.onNetwork(other, tried);
    if (at !== null) return at;
    if (!ip || !reachable) throw new NoRoute(REMOTE_NOT_FOUND.replace('%s', name));
    log('device: ' + udid + ' answers at ' + ip + ', but not on its pairing port; searching the other dynamic ports');
    const started = Date.now();
    const ports = [];
    for (let p = PAIRING_PORT + 1; p < 65536; p++) if (p !== 62078 && !was(ip, p)) ports.push(p);
    this.pct = 0;
    const found = await sweep(ports, pct => { this.pct = pct; }, 64, 250, 2.0, ip);
    log('device: searched ' + ports.length + ' ports at ' + ip + ' in ' + Math.round((Date.now() - started) / 1000) + ' s');
    if (found === null) throw new OpenError(NOT_FOUND);
    savePort(found, udid);
    seen();
    return [ip, found];
  }
}

let search = null;

/** Where the RemotePairing service answers: [host, port]. A closed port
 *  refuses at once; on mobile data alone every port does, so then nothing
 *  more is searched (RefusedOnMobileData). `progress(pct)`
 *  while the ports are searched; with `wait` false, Searching is thrown
 *  rather than waiting for that search. */
async function endpoint(progress = () => {}, wait = true) {
  const e = overrideEndpoint();
  if (e) return e;
  const other = module.exports.remote();
  const same = search && ((search.other || {}).udid || '') === ((other || {}).udid || '');
  if (!search || search.done || !same) search = new Search(other);
  const s = search;
  let shown = null;
  while (!s.done) {
    await Promise.race([s.promise, sleep(250)]);
    if (s.done) break;
    if (s.pct !== null) {
      if (!wait) throw new Searching(SEARCHING.replace('%d%%', s.pct + '%'));
      if (s.pct !== shown) { shown = s.pct; progress(s.pct); }
    }
  }
  if (s.error) throw s.error;
  return s.result;
}

/** How far the search of the dynamic ports is (0-100), or null when none runs. */
function searching() { return search && !search.done ? search.pct : null; }

/** The first of `ports` (on 10.7.0.1) that answers as the RemotePairing
 *  service, or null: connections opened `window` at a time and at most
 *  `rate` a second; one that accepts is asked the handshake. Those that got
 *  no answer in `wait` seconds are tried again at the end, slower. Throws
 *  NoRoute when no port answered at all. `stop.on` ends it early. */
async function sweep(ports, progress, window = 64, rate = 250, waitSec = 2.0, host = null, stop = null, asked = null) {
  const total = ports.length, answered = [false];
  const accepted = async (batch, win, r, offset) => {
    const silent = [];
    const found = await connects(batch, win, r, waitSec, silent, answered,
      n => progress(Math.min(99, Math.floor((offset + n) * 100 / Math.max(total, 1)))), host, stop, asked);
    return [found, silent];
  };
  let [found, silent] = await accepted(ports, window, rate, 0);
  if (stop && stop.on) return found;
  if (found === null && silent.length) {
    log('device: ' + silent.length + " ports did not answer; trying them again");
    [found, silent] = await accepted(silent, 16, 50, total - silent.length);
  }
  if (found === null && !answered[0]) throw new NoRoute(NO_ROUTE);
  return found;
}

/** Opens connections to `ports`; the first that accepts and answers the
 *  handshake is returned (null when none does). `silent` gets those that did
 *  not answer, answered[0] turns true when any did. `asked`: what is asked of
 *  a port that accepts, in knock's place, dialled as direct.js does: `host` is
 *  then one of this iPhone's own addresses. */
function connects(ports, window, rate, waitSec, silent, answered, done, host = null, stop = null, asked = null) {
  host = host || loopbackIp();
  const where = asked ? { host: direct.mapped(host), family: 6 } : { host };
  return new Promise(resolve => {
    let next = 0, active = 0, finished = 0, settled = false, knocking = 0;
    const accepted = [];
    const begun = Date.now();
    const finish = v => { if (!settled) { settled = true; clearInterval(timer); resolve(v); } };
    const tryKnocks = () => {
      while (accepted.length && !settled) {
        const port = accepted.shift();
        knocking++;
        (asked ? asked(port) : knock(host, port, 3)).then(k => {
          knocking--;
          if (k === ANSWERED) finish(port);
          else check();
        });
      }
    };
    const check = () => {
      if (settled) return;
      done(finished);
      if (next >= ports.length && active === 0 && knocking === 0 && !accepted.length) finish(null);
    };
    const start = port => {
      active++;
      const s = net.connect({ ...where, port });
      let over = false;
      const end = kind => {
        if (over) return;
        over = true; active--; finished++;
        let itself = false;
        if (kind === 'accepted') { try { itself = s.localPort === port; } catch (e) { itself = true; } }
        s.destroy();
        if (kind === 'accepted' || kind === 'refused') answered[0] = true;
        if (kind === 'silent') silent.push(port);
        if (kind === 'accepted' && !itself) { accepted.push(port); tryKnocks(); }
        check();
      };
      s.setTimeout(waitSec * 1000, () => end('silent'));
      s.once('connect', () => end('accepted'));
      s.once('error', e => end(e.code === 'ECONNREFUSED' ? 'refused' : 'silent'));
    };
    const pump = () => {
      if (settled) return;
      if (stop && stop.on) { finish(null); return; }
      const allowed = (Date.now() - begun) / 1000 * rate + window;
      while (active < window && next < ports.length && next < allowed) start(ports[next++]);
      check();
    };
    const timer = setInterval(pump, 50);
    pump();
  });
}

/** The CDTunnel to the device and our TCP stack on it, by one of two routes.
 *  `where` the RemotePairing service's [host, port], as `endpoint` found it:
 *  pair-verify, createListener, then TLS-PSK. `where` a LockdownAt
 *  (`lockdownEndpoint`): a lockdown session with the record's lockdown keys,
 *  then CoreDeviceProxy in TLS, under lockdownd's heartbeat (lockdown.js). */
class Tunnel {
  static async open(record, where) {
    const t = new Tunnel();
    t.heartbeat = null;
    let reader, writer;
    if (where instanceof LockdownAt) {
      t.route = 'lockdown';
      [reader, writer] = await t.openLockdown(record, where);
    } else {
      t.route = 'RemotePairing';
      [reader, writer] = await t.openRppairing(record, where);
    }
    return t.start(reader, writer);
  }

  async openLockdown(record, where) {
    if (!record.lockdown) throw new OpenError('this pairing has no lockdown record');
    let stream;
    try {
      for (const begun = Date.now(); ;) {
        try {
          [stream, this.heartbeat] = await lockdown.coreDeviceProxy(where.host, where.port, record.lockdown,
            ...(where.direct ? [direct.dial] : []));
          break;
        } catch (e) {
          // As the pairing port: refused until iOS has reopened it in Airplane Mode.
          if (!(e instanceof lockdown.Refused) || where.direct || Date.now() - begun >= AIRPLANE_SETTLE || !(await netinfo.links()).offline) throw e;
          await sleep(AIRPLANE_KNOCK);
        }
      }
    } catch (e) {
      if (e instanceof lockdown.NotPaired) { log('device: ' + e.message); throw new NotPaired(); }
      if (e instanceof lockdown.HungUp) { log('device: ' + e.message); throw where.direct ? new OpenError(e.message) : new LockdownClosed(LOCKDOWN_CLOSED); }
      if (e instanceof lockdown.Refused) {
        log('device: ' + e.message);
        const links = await netinfo.links();
        if (links.mobileOnly && !where.direct) {
          log('device: on mobile data, not Wi-Fi (' + links.summary() + ')');
          throw new RefusedOnMobileData(REFUSED_ON_MOBILE_DATA.replace('%s', where.host).replace('%d', where.port));
        }
        throw new OpenError(LOCKDOWN_REFUSED.replace('%s', e.message));
      }
      if (e instanceof TimeoutError) throw new NoRoute(NO_ROUTE);
      if (e instanceof lockdown.LockdownError || e instanceof sock.ConnError) throw new OpenError('lockdown: ' + e.message);
      throw e;
    }
    this.conn = stream;
    log('device: CoreDeviceProxy up through lockdownd (' + (stream.tls ? 'TLS' : 'plain') + ')');
    return [stream, stream];
  }

  async openRppairing(record, where) {
    if (!record.host) throw new OpenError('this pairing has no RemotePairing record');
    const t = this;
    const near = where instanceof PairingAt;
    const [host, pairingPort] = near ? [where.host, where.port] : where;
    try {
      t.control = await rppairing.Control.open(host, pairingPort, record, ...(near ? [direct.dial] : []));
    } catch (e) {
      if (e instanceof rppairing.NotPaired) throw new NotPaired();
      if (e instanceof rppairing.Refused) {
        log('device: ' + e.message);
        if (near) throw new OpenError(e.message);
        forgetPort();
        throw new OpenError(MOVED);
      }
      if (e instanceof rppairing.VerifyError || e instanceof TimeoutError) {
        if (near) throw new OpenError('pair-verify: ' + e.message.replace(` (${rppairing.NO_ANSWER})`, ''));
        if (e.message.includes(rppairing.NO_ANSWER)) { log('device: ' + e.message); throw new NoRoute(NO_ROUTE); }
        throw new OpenError('pair-verify: ' + e.message);
      }
      throw e;
    }
    log('device: pair-verify ok');
    let port, reader, writer;
    for (const last of near ? [false, true] : [true]) {
      // At this iPhone's own address a second listener is asked for when the first one fails (iLoader X's).
      try { port = await t.control.createTcpListener(); } catch (e) {
        t.control.close();
        throw new OpenError('tunnel listener: ' + e.message);
      }
      t.conn = null;
      try {
        t.conn = near ? await dialNear(host, port) : await sock.connect(host, port, 15000);
        [reader, writer] = await tlsPsk.connect(t.conn, t.control.psk, ...(near ? [NEAR_TLS_WAIT] : []));
        break;
      } catch (e) {
        if (last) {
          t.close();
          throw new OpenError('tunnel port ' + port + ': ' + e.message);
        }
        if (t.conn) t.conn.close();
        log(`device: tunnel port ${port}: ${e.message}; asking for another`);
      }
    }
    log('device: TLS-PSK tunnel up on port ' + port);
    return [reader, writer];
  }

  /** The CDTunnel handshake on the stream, then our TCP stack on it. */
  async start(reader, writer) {
    const t = this;
    let info, rest;
    try {
      const request = Buffer.from(pyJson({ mtu: 16000, type: 'clientHandshakeRequest' }, false));
      const len = Buffer.alloc(2); len.writeUInt16BE(request.length, 0);
      await writer.write(Buffer.concat([Buffer.from('CDTunnel'), len, request]));
      let got = Buffer.alloc(0);
      for (;;) {
        got = Buffer.concat([got, await reader.read(30000)]);
        if (got.length >= 10) {
          if (got.toString('latin1', 0, 8) !== 'CDTunnel') throw new OpenError('CDTunnel answer without its magic');
          const n = got.readUInt16BE(8);
          if (got.length >= 10 + n) { info = JSON.parse(got.subarray(10, 10 + n).toString('utf8')); rest = got.subarray(10 + n); break; }
        }
      }
    } catch (e) {
      t.close();
      throw e instanceof OpenError ? e : new OpenError('CDTunnel: ' + e.message);
    }
    const addr = v => {
      try { const a = String(v).split('/')[0]; return net.isIPv6(a) ? mdns.ipv6Bytes(a) : null; } catch (e) { return null; }
    };
    const params = info.clientParameters || {};
    const client = addr(params.address), server = addr(info.serverAddress);
    const rsdPort = parseInt(info.serverRSDPort, 10);
    if (!client || !server || !rsdPort) {
      t.close();
      throw new OpenError('incomplete CDTunnel answer: ' + JSON.stringify(info).slice(0, 300));
    }
    const mtu = parseInt(params.mtu, 10) || 1280;
    log('device: tunnel ' + mdns.ipv6Text(client) + ' -> ' + mdns.ipv6Text(server) + ', RSD port ' + rsdPort + ', MTU ' + mtu);
    t.rsdPort = rsdPort;
    t.closed = false;
    // One packet a write, so one a TLS record, as idevice and iOS's own tools send them. Joined, packets were cut
    // where a record ended, and iOS 27's tunnel stopped for good at the end of a megabyte.
    t.outgoing = [];
    t.writing = false;
    t.writer = writer;
    t.stack = new Stack(client, server, mtu, p => t.enqueue(p));
    t.stack.sending = () => (t.writing ? ', a write to it waits' : ', everything was sent');
    t.readLoop(reader, rest);
    return t;
  }

  enqueue(p) {
    if (this.closed) return;
    this.outgoing.push(p);
    if (!this.writing) this.flush();
  }

  async flush() {
    this.writing = true;
    try {
      while (this.outgoing.length && !this.closed) {
        await this.writer.write(this.outgoing.shift());
      }
    } catch (e) {
      this.outgoing = [];
      if (!this.closed) {
        log('device: the tunnel stopped sending: ' + e.message);
        this.stack.linkDown('the tunnel closed: ' + e.message);
      }
    } finally {
      this.writing = false;
    }
  }

  async readLoop(reader, rest) {
    const assembler = new Reassembler();
    for (const p of assembler.push(rest)) this.stack.deliver(p);
    for (;;) {
      let data;
      try { data = await reader.read(); } catch (e) {
        if (!this.closed) log('device: tunnel closed: ' + e.message);
        this.stack.linkDown('the tunnel closed: ' + e.message);
        this.closed = true;
        return;
      }
      for (const p of assembler.push(data)) this.stack.deliver(p);
    }
  }

  close() {
    this.closed = true;
    if (this.stack) this.stack.linkDown('the tunnel closed');
    for (const c of [this.conn, this.control]) if (c) { try { c.close(); } catch (e) { /* gone */ } }
    // Last: iOS closes the tunnel once its heartbeat stops, which it does here
    // unless another tunnel is open under it.
    const beat = this.heartbeat;
    this.heartbeat = null;
    lockdown.release(beat);
  }
}

class Session {
  static async open(record, where) {
    const s = new Session();
    s.tunnel = await Tunnel.open(record, where);
    // On the lockdown route lockdownd's heartbeat is answered already, and
    // another (JIT's, over RSD) would end it (startDebugHeartbeat).
    s.onLockdown = s.tunnel.route === 'lockdown';
    // This iPhone's own address when it opened there, without a VPN (direct.js).
    s.direct = where instanceof PairingAt || (where instanceof LockdownAt && where.direct) ? where.host : '';
    try { await s.discover(); } catch (e) { s.close(); throw e; }
    const udid = s.properties.UniqueDeviceID;
    s.udid = typeof udid === 'string' && udid ? udid : record.peer.udid;
    return s;
  }
  /** Asks RSD for the device's services, through this tunnel. Asked again
   *  after the developer disk image went on, the list has its services too:
   *  tunnels kept open (pymobiledevice3's tunneld) do so (siboot 2.2.0). */
  async discover() {
    try {
      const rsd = await this.tunnel.stack.connect(this.tunnel.rsdPort);
      try { [this.services, this.properties] = await xpc.rsdHandshake(rsd, hostUuid()); } finally { rsd.close(); }
    } catch (e) {
      if (e instanceof TcpError || e instanceof xpc.XpcError || e instanceof TimeoutError) throw new OpenError('RSD: ' + e.message);
      throw e;
    }
    log('device: RSD lists ' + Object.keys(this.services).length + ' services');
  }
  close() { this.tunnel.close(); }
  port(names) {
    for (const n of names) if (this.services[n] !== undefined) return this.services[n];
    throw new OpenError('the device does not offer ' + names[0] + ' (Developer Mode off?)');
  }
  async connect(names) {
    try { return await this.tunnel.stack.connect(this.port(names)); } catch (e) {
      if (e instanceof TcpError) throw new OpenError(e.message);
      throw e;
    }
  }
}

module.exports = { LOOPBACK, loopbackIp, PAIRING_PORT, WIREGUARD, LOCALDEVVPN, NO_VPN, NO_ROUTE, WIREGUARD_TAKEN, MOBILE_DATA,
  MOBILE_DATA_WIREGUARD, REFUSED_ON_MOBILE_DATA, REFUSED_IN_AIRPLANE_MODE, AIRPLANE_SETTLE, NO_ANSWER, NOT_FOUND, MOVED, SEARCHING, REMOTE_NEEDS_WIFI,
  REMOTE_NOT_FOUND, LOCKDOWN_CLOSED, LOCKDOWN_REFUSED, LockdownClosed, LockdownAt, PairingAt, lockdownEndpoint, remote, remoteName, browse, ownAddresses, txt, Search, OpenError, NoRoute,
  RefusedOnMobileData, Searching, NotPaired, hostUuid, overrideEndpoint, tcpEcho, vpnUp, loopbackKind, notUpWhy, route,
  knock, ask, ANSWERED, CLOSED, SILENT, REFUSED, HUNG_UP, advertisedPorts, endpoint, searching, sweep, Tunnel, Session, savedPort, savePort,
  forgetPort, onNetwork, onWifi, SERVICES, LAST, whoAnswered, whyNone, looksApple };
