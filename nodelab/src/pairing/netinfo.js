'use strict';
// What this device's network looks like from inside Node.js Lab: its
// interfaces and addresses (os.networkInterfaces, where the a-Shell build
// runs `ifconfig`), the Wi-Fi IPv4 address the announcement's A record needs,
// and LocalDevVPN's tunnel.

const os = require('os');
const dgram = require('dgram');

const VPN_PEER = '10.7.0.1';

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

/** LocalDevVPN's tunnel: a utun with a 10.7.x.x address. */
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

/** {how, interfaces, wifi {iface, addr, mask, broadcast, ifindex}, vpn {iface, addr, peer}, v6, route, inets, inet6s} */
async function discover() {
  const ifaces = interfaces();
  const info = { how: 'os.networkInterfaces', interfaces: ifaces, wifi: null, vpn: null, v6: null,
    route: await routeAddress(), inets: [], inet6s: [] };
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
  }
  if (!ifaces.length && info.route && !info.route.startsWith('10.7.')) {
    info.wifi = { iface: '?', addr: info.route, mask: '255.255.255.0', broadcast: broadcast(info.route, '255.255.255.0'), ifindex: 0 };
    info.how += ' + route';
  }
  return info;
}

/** Whether Wi-Fi has an IPv4 address now: true, false, or null when nothing could be read. */
function wifiJoined() {
  const ifaces = interfaces();
  if (!ifaces.length) return null;
  return lan(ifaces, null) !== null;
}

module.exports = { VPN_PEER, interfaces, lan, discover, wifiJoined, routeAddress, broadcast, isVpn };
