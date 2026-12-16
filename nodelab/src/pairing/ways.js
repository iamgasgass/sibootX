'use strict';
// The ways an announcement gets from Node.js Lab to this device's own
// mDNSResponder. Port of ashell/sibootx/pairing/ways.py (which says why:
// multicast is refused without the entitlement; a datagram to the Wi-Fi
// subnet's broadcast address or to this device's own Wi-Fi addresses, port
// 5353, reaches mDNSResponder while it has a question open). Node's dgram
// has no IP_BOUND_IF, so that way is not offered here.

const dgram = require('dgram');
const mdns = require('./mdns');

const WAYS = {
  'uni-wifi': ["unicast to this device's Wi-Fi IPv4 address", { family: 4, dest: 'wifi' }],
  'uni-wifi-5353': ['the same from a socket bound to 5353', { family: 4, dest: 'wifi', srcPort: 5353 }],
  'uni-wifi-srcbound': ['the same from a socket bound to the Wi-Fi address', { family: 4, dest: 'wifi', bindIp: true }],
  'uni-wifi-connect': ['the same through a connected socket', { family: 4, dest: 'wifi', connect: true }],
  'bc-subnet': ["the Wi-Fi subnet's broadcast address", { family: 4, dest: 'subnet', broadcast: true }],
  'bc-5353': ['the same from a socket bound to 5353', { family: 4, dest: 'subnet', broadcast: true, srcPort: 5353 }],
  'bc-subnet-srcbound': ['the same from a socket bound to the Wi-Fi address', { family: 4, dest: 'subnet', broadcast: true, bindIp: true }],
  'bc-subnet-connect': ['the same through a connected socket', { family: 4, dest: 'subnet', broadcast: true, connect: true }],
  uni6: ["unicast to en0's IPv6 link-local address", { family: 6, dest: 'v6-link' }],
  'uni6-global': ["unicast to each of en0's other IPv6 addresses", { family: 6, dest: 'v6-global' }],
  'uni-target': ["unicast to another iPhone's Wi-Fi IPv4 address (pairing it: Tools › Devices)", { family: 4, dest: 'target' }],
};

// One name, three independent paths: one that a network refuses does not matter. Another iPhone on the Wi-Fi gets
// the subnet's broadcast too, and, when its address is typed (a network that drops broadcasts), a unicast of its own.
const DEFAULT = ['uni-wifi', 'bc-subnet', 'uni6'];
const TARGET = 'uni-target';

function errText(e) {
  if (!e) return '';
  return e.code ? (e.code + ' ' + (e.syscall || '') + ' ' + (e.address || '')).trim() : String(e.message || e);
}

/** This device's Wi-Fi as `netinfo.discover()` found it. */
class Net {
  constructor(info, target = null) {
    const wifi = (info && info.wifi) || {};
    this.target = target || null;
    this.ip = wifi.addr || null;
    this.broadcast = wifi.broadcast || null;
    this.iface = wifi.iface || 'en0';
    this.v6 = (info && info.v6) || null;
    this.v6Global = ((info && info.inet6s) || []).filter(([i, a]) => i === this.iface && !a.toLowerCase().startsWith('fe80'))
      .map(([, a]) => a.split('%')[0]);
  }
}

class Way {
  constructor(net, id) {
    if (!WAYS[id]) throw new Error('no way ' + id);
    this.net = net; this.id = id;
    [this.title, this.spec] = WAYS[id];
    this.sock = null; this.dests = []; this.sent = 0; this.failed = 0; this.lastError = '';
  }

  destinations() {
    const d = this.spec.dest, n = this.net;
    if (d === 'wifi') return n.ip ? [[n.ip, mdns.PORT]] : [];
    if (d === 'subnet') return n.broadcast ? [[n.broadcast, mdns.PORT]] : [];
    if (d === 'target') return n.target ? [[n.target, mdns.PORT]] : [];
    if (d === 'v6-link') return n.v6 ? [[n.v6 + '%' + n.iface, mdns.PORT]] : [];
    return n.v6Global.map(a => [a, mdns.PORT]);
  }

  /** Rejects with the socket's error, or a plain Error when this network
   * gives the way no destination (no Wi-Fi). */
  async open() {
    const spec = this.spec, n = this.net;
    this.dests = this.destinations();
    if (!this.dests.length) { const e = new Error('no destination on this network'); e.noDestination = true; throw e; }
    const s = dgram.createSocket({ type: spec.family === 6 ? 'udp6' : 'udp4', reuseAddr: Boolean(spec.srcPort) });
    this.sock = s;
    s.on('error', e => { this.lastError = errText(e); });
    // A socket bound to 5353 also gets what others send there: read away, so its buffer never fills.
    s.on('message', () => {});
    try {
      await new Promise((resolve, reject) => {
        const fail = e => reject(e);
        s.once('error', fail);
        const done = () => { s.removeListener('error', fail); resolve(); };
        if (spec.bindIp) s.bind({ address: n.ip, port: 0 }, done);
        else if (spec.srcPort) s.bind({ port: spec.srcPort }, done);
        else s.bind({ port: 0 }, done);
      });
      if (spec.broadcast) s.setBroadcast(true);
      if (spec.connect) {
        await new Promise((resolve, reject) => s.connect(this.dests[0][1], this.dests[0][0], e => (e ? reject(e) : resolve())));
      }
    } catch (e) {
      this.close();
      throw e;
    }
  }

  /** To every destination; the first error (text) or null. */
  async send(data) {
    let first = null;
    for (const [addr, port] of this.dests) {
      try {
        await new Promise((resolve, reject) => {
          const cb = e => (e ? reject(e) : resolve());
          if (this.spec.connect) this.sock.send(data, cb); else this.sock.send(data, port, addr, cb);
        });
        this.sent += 1;
      } catch (e) {
        this.failed += 1;
        first = first || errText(e);
        this.lastError = first;
      }
    }
    return first;
  }

  close() {
    if (this.sock) {
      try { this.sock.close(); } catch (e) { /* closed already */ }
      this.sock = null;
    }
  }
}

module.exports = { WAYS, DEFAULT, TARGET, Net, Way, errText };
