'use strict';
// What this device's network looks like from inside Node.js Lab: its
// interfaces and addresses (os.networkInterfaces, where the a-Shell build
// runs `ifconfig`), the Wi-Fi IPv4 address the announcement's A record needs,
// the loopback's tunnel (WireGuard or LocalDevVPN), and whether Wi-Fi or
// mobile data is on (`links`).

const os = require('os');
const dgram = require('dgram');
const net = require('net');

const VPN_PEER = '10.7.0.1';
// Which app the tunnel is, by the address it gives this device:
// SideStore.conf (siboot X's Loopback.conf is the same) and LocalDevVPN's
// default.
const VPN_KINDS = { '10.7.0.10': 'WireGuard', '10.7.0.0': 'LocalDevVPN' };

/** [{name, flags, inet: [{addr, peer, mask, broadcast}], inet6: [addr]}] */
function interfaces() {
  let raw = {};
  try { raw = os.networkInterfaces(); } catch (e) { return []; }
  return Object.keys(raw).map(name => {
    const i = { name, flags: [], inet: [], inet6: [] };
    for (const a of raw[name] || []) {
      if (a.family === 'IPv4' || a.family === 4) i.inet.push({ addr: a.address, peer: null, mask: a.netmask || null, broadcast: null });
      else i.inet6.push(a.scopeid ? a.address + '%' + name : a.address);
    }
    return i;
  });
}

const linkLocal = addr => addr.startsWith('169.254.') || addr.startsWith('127.');

function ip4ToInt(a) { return a.split('.').reduce((n, o) => n * 256 + (Number(o) & 255), 0) >>> 0; }
function intToIp4(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
function broadcast(addr, mask) {
  try { return intToIp4((ip4ToInt(addr) | (~ip4ToInt(mask) >>> 0)) >>> 0); } catch (e) { return null; }
}

// The most addresses a look or an announcement goes to one by one: a /22.
const SUBNET_LIMIT = 1022;

/** Every other address of `addr`'s subnet, nearest first, at most `limit` (a
 *  wider subnet gives the addresses around `addr`). What a question or an
 *  announcement is sent to one by one where nothing can go to the whole Wi-Fi
 *  at once: an app without the multicast entitlement can't multicast, and a
 *  broadcast it sends may never leave the iPhone. [] for an address or mask
 *  that isn't IPv4. The a-Shell build's netinfo.subnet_hosts. */
function subnetHosts(addr, mask, limit = SUBNET_LIMIT) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  if (typeof addr !== 'string' || typeof mask !== 'string' || !v4.test(addr) || !v4.test(mask)) return [];
  if (addr.split('.').concat(mask.split('.')).some(o => Number(o) > 255)) return [];
  const a = ip4ToInt(addr), m = ip4ToInt(mask), host = (~m) >>> 0;
  if (m === 0 || (host & (host + 1)) !== 0) return [];      // not a contiguous mask
  const net = (a & m) >>> 0, last = (net | host) >>> 0;
  const out = [];
  for (let step = 1; out.length < limit && (a - step > net || a + step < last); step++) {
    for (const h of [a - step, a + step]) if (h > net && h < last && out.length < limit) out.push(intToIp4(h >>> 0));
  }
  return out;
}

/** The address the system would send from towards the local network: a UDP
 *  connect sends nothing. */
async function routeAddress() {
  for (const target of ['192.168.1.1', '10.255.255.255', '172.16.0.1']) {
    const addr = await new Promise(resolve => {
      const s = dgram.createSocket('udp4');
      const done = v => { try { s.close(); } catch (e) { /* closed */ } resolve(v); };
      s.on('error', () => done(null));
      try {
        s.connect(9, target, () => {
          try { done(s.address().address); } catch (e) { done(null); }
        });
      } catch (e) { done(null); }
      setTimeout(() => done(null), 1000);
    });
    if (addr && addr !== '0.0.0.0' && !linkLocal(addr)) return addr;
  }
  return null;
}

/** The loopback's tunnel: a utun with a 10.7.x.x address (its own, or its
 *  peer's: LocalDevVPN's peer is 10.7.0.1). */
function isVpn(iface, entry) {
  return /^(utun|ipsec)/.test(iface) && (entry.addr.startsWith('10.7.') || (entry.peer || '').startsWith('10.7.'));
}

/** [interface, inet entry] of this device's Wi-Fi, or null: any `en`
 *  interface with an IPv4 address that is not link-local, the one the system
 *  routes the local network through first, then en0, then the first. */
function lan(ifaces, route) {
  const found = [];
  for (const i of ifaces) {
    if (!/^en\d+$/.test(i.name)) continue;
    for (const e of i.inet) if (!linkLocal(e.addr)) found.push([i, e]);
  }
  return found.find(f => f[1].addr === route) || found.find(f => f[0].name === 'en0') || found[0] || null;
}

/** The Wi-Fi interface when it has no IPv4 address but an IPv6 one of its own: a link-local one doesn't count, every
 *  interface has that (iLoader X's NetworkStatus.links). null without. */
function lan6(ifaces) {
  return ifaces.find(i => /^en\d+$/.test(i.name) && i.inet6.some(a => !a.toLowerCase().startsWith('fe80') && a !== '::1')) || null;
}

/** {how, interfaces, wifi {iface, addr, mask, broadcast, ifindex}, wifi6 {iface} when it gives IPv6 alone, vpn {iface, addr, peer} (the loopback), v6, route,
 *  inets, inet6s} */
async function discover() {
  const ifaces = interfaces();
  const info = { how: 'os.networkInterfaces', interfaces: ifaces, wifi: null, vpn: null, v6: null,
    route: await routeAddress(), inets: [], inet6s: [], wifi6: null };
  for (const i of ifaces) {
    for (const e of i.inet) {
      if (!e.addr.startsWith('127.')) info.inets.push([i.name, e.addr]);
      if (!linkLocal(e.addr) && isVpn(i.name, e)) info.vpn = { iface: i.name, addr: e.addr, peer: e.peer || VPN_PEER };
    }
    for (const a of i.inet6) if (a !== '::1') info.inet6s.push([i.name, a]);
  }
  const l = lan(ifaces, info.route);
  if (l) {
    const [i, e] = l;
    const mask = e.mask || '255.255.255.0';
    info.wifi = { iface: i.name, addr: e.addr, mask, broadcast: e.broadcast || broadcast(e.addr, mask), ifindex: 0 };
    const v6 = i.inet6.find(a => a.toLowerCase().startsWith('fe80'));
    info.v6 = v6 ? v6.split('%')[0] : null;
  } else {
    // A Wi-Fi that gives no IPv4 address (IPv6 alone, with NAT64): the interface with an IPv6 one of its own.
    const i = lan6(ifaces);
    if (i) {
      info.wifi6 = { iface: i.name };
      const v6 = i.inet6.find(a => a.toLowerCase().startsWith('fe80'));
      info.v6 = v6 ? v6.split('%')[0] : null;
    }
  }
  if (!ifaces.length && info.route && !info.route.startsWith('10.7.')) {
    info.wifi = { iface: '?', addr: info.route, mask: '255.255.255.0', broadcast: broadcast(info.route, '255.255.255.0'), ifindex: 0 };
    info.how += ' + route';
  }
  return info;
}

/** Wi-Fi and mobile data now, as iLoader X's (SideInstaller's)
 *  `NetworkStatus.Links` reads them (siboot 2.2.0). `known` is false when no
 *  interface could be read. */
class Links {
  constructor(wifi, mobile, known = true) {
    this.wifi = wifi; this.mobile = mobile; this.known = known;
    this.probed = false;   // mobile data told by the internet answering (`links`)
  }
  /** On mobile data and not on Wi-Fi. iOS keeps this iPhone's remote pairing
   *  listener closed then, so every new connection the loopback carries to it
   *  is refused, on every port; a tunnel opened in Airplane Mode keeps working
   *  once mobile data is back (SideInstaller's notes: iPhone 16, iOS 27.2.1,
   *  2026-11-26). */
  get mobileOnly() { return this.known && this.mobile && !this.wifi; }
  /** Neither Wi-Fi nor mobile data: Airplane Mode, as a rule. */
  get offline() { return this.known && !this.mobile && !this.wifi; }
  summary() {
    if (!this.known) return 'no interface could be read';
    return 'Wi-Fi ' + (this.wifi ? 'on' : 'off') + ', mobile data ' + (this.mobile ? 'on' : 'off') +
      (this.probed ? (this.mobile ? ' (the internet answers)' : ' (the internet does not answer)') : '');
  }
}

/** Links from the interfaces. Wi-Fi is what `lan` finds: an `en` interface
 *  with an IPv4 address that isn't link-local, en0 or not (BariStore 1.3.4), or one
 *  with an IPv6 address alone (`lan6`).
 *  Mobile data is a pdp_ip interface with an IPv4 address, or an IPv6 one
 *  that isn't link-local (an IPv6-only carrier gives it no IPv4). The a-Shell
 *  build also asks for UP in ifconfig's flags; os.networkInterfaces has no
 *  flags, and lists an address only on an interface that has one. */
function linksOf(ifaces) {
  if (!ifaces.length) return new Links(false, false, false);
  const wifi = lan(ifaces, null) !== null || lan6(ifaces) !== null;
  const mobile = ifaces.some(i => i.name.startsWith('pdp_ip') &&
    (i.inet.length > 0 || i.inet6.some(a => !a.toLowerCase().startsWith('fe80'))));
  return new Links(wifi, mobile);
}

// Where the internet is tried: the host the sign-in goes to first.
const INTERNET = ['gsa.apple.com', 443];

/** Whether a TCP connection to host:port opens within `ms`. */
function reachable(host, port, ms) {
  return new Promise(resolve => {
    let settled = false;
    const s = net.connect({ host, port });
    const done = v => { if (!settled) { settled = true; clearTimeout(t); s.destroy(); resolve(v); } };
    const t = setTimeout(() => done(false), ms);
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

/** The address this iPhone sends from toward host:port (a UDP connect
 *  sends nothing), or null. */
function routeSource(host, port) {
  return new Promise(resolve => {
    const s = dgram.createSocket('udp4');
    let settled = false;
    const done = v => { if (!settled) { settled = true; clearTimeout(t); try { s.close(); } catch (e) { /* closed */ } resolve(v); } };
    const t = setTimeout(() => done(null), 1000);
    s.on('error', () => done(null));
    try {
      s.connect(port, host, () => {
        try { done(s.address().address); } catch (e) { done(null); }
      });
    } catch (e) { done(null); }
  });
}

/** True when the route toward the internet goes out through the same tunnel
 *  as the route to 10.7.0.1: a VPN that takes every route (some mihomo apps
 *  build their TUN from their own settings, at 198.18.0.1, whatever
 *  Loopback.yaml says), with its loopback-address handing 10.7.0.1 back.
 *  The address has to be a utun's or ipsec's: without any VPN both routes go
 *  out from Wi-Fi or mobile data. */
async function fullTunnel() {
  const [out, back] = await Promise.all([module.exports.routeSource('1.1.1.1', 53),
    module.exports.routeSource(VPN_PEER, 62078)]);
  if (!out || out === '0.0.0.0' || out !== back) return false;
  return module.exports.interfaces().some(i => /^(utun|ipsec)/.test(i.name) && i.inet.some(e => e.addr === out));
}

// Where the internet is asked through a full-tunnel VPN: Apple's own check
// that the internet answers, over plain HTTP (`answers`).
const ANSWERS = ['captive.apple.com', 80];

/** Whether host:port answers an HTTP request with anything at all within
 *  `ms`. A full-tunnel VPN on a gVisor stack (mihomo's, sing-tun's
 *  TCPForwarder.Forward) takes every connection itself before it dials out,
 *  Airplane Mode or not, and closes it without a byte when its own dial
 *  fails: so a connection alone says nothing there, and the answer does. */
function answers(host, port, ms) {
  return new Promise(resolve => {
    let settled = false;
    const s = net.connect({ host, port });
    const done = v => { if (!settled) { settled = true; clearTimeout(t); s.destroy(); resolve(v); } };
    const t = setTimeout(() => done(false), ms);
    s.once('connect', () => {
      s.write(`GET /hotspot-detect.html HTTP/1.0\r\nHost: ${ANSWERS[0]}\r\nConnection: close\r\n\r\n`);
    });
    s.once('data', () => done(true));
    s.once('end', () => done(false));
    s.once('close', () => done(false));
    s.once('error', () => done(false));
  });
}

/** Whether the internet answers now: a connection to INTERNET, or, through a
 *  full-tunnel VPN (`fullTunnel`), an answer from ANSWERS. */
async function internetAnswers(ms) {
  if (await module.exports.fullTunnel()) return module.exports.answers(ANSWERS[0], ANSWERS[1], ms);
  return module.exports.reachable(INTERNET[0], INTERNET[1], ms);
}

/** Links now. Node lists only interfaces that are up and running (libuv's
 *  uv_interface_addresses), and iOS shows pdp_ip0 up but not running
 *  (`flags=8011<UP,POINTOPOINT,MULTICAST>`), so mobile data is often not
 *  listed at all. Then, with no Wi-Fi, whether the internet answers tells
 *  it: on mobile data it does, in Airplane Mode it doesn't (the loopback
 *  carries only 10.7.0.0/24). */
/** The loopback's tunnel among `ifaces`: {iface, addr, peer, kind} (kind:
 *  VPN_KINDS's name, or null), or null. */
function vpnOf(ifaces) {
  for (const i of ifaces) {
    for (const e of i.inet) {
      if (!linkLocal(e.addr) && isVpn(i.name, e)) {
        return { iface: i.name, addr: e.addr, peer: e.peer || VPN_PEER, kind: VPN_KINDS[e.addr] || null };
      }
    }
  }
  return null;
}

function discoverVpn() {
  return vpnOf(module.exports.interfaces());
}

async function links() {
  const ifaces = module.exports.interfaces();
  const l = linksOf(ifaces);
  if (!l.known || l.wifi || l.mobile || ifaces.some(i => i.name.startsWith('pdp_ip'))) return l;
  l.mobile = await module.exports.internetAnswers(1500);
  l.probed = true;
  return l;
}

module.exports = { VPN_PEER, VPN_KINDS, INTERNET, ANSWERS, SUBNET_LIMIT, vpnOf, discoverVpn, interfaces, lan, lan6, discover, Links,
  linksOf, links, reachable, routeSource, fullTunnel, answers, internetAnswers, routeAddress, broadcast, subnetHosts, isVpn };
