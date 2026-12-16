'use strict';
// mDNS packets (RFC 6762, RFC 6763): the pairable host's announcement and a
// parser. The announcement is one response (QR, AA; id 0; no questions) with
// PTR, SRV, TXT and A (and AAAA) records; SRV, TXT, A and AAAA carry the
// cache-flush bit. The same shape the a-Shell build sends (device-proven).

const net = require('net');

const PORT = 5353;
const A = 1, PTR = 12, TXT = 16, AAAA = 28, SRV = 33;

function name(n) {
  const out = [];
  for (const label of n.replace(/\.$/, '').split('.')) {
    const raw = Buffer.from(label, 'utf8').subarray(0, 63);
    out.push(Buffer.from([raw.length]), raw);
  }
  out.push(Buffer.from([0]));
  return Buffer.concat(out);
}

function record(owner, kind, rdata, ttl, unique = false) {
  const h = Buffer.alloc(10);
  h.writeUInt16BE(kind, 0); h.writeUInt16BE(1 | (unique ? 0x8000 : 0), 2); h.writeUInt32BE(ttl, 4); h.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([name(owner), h, rdata]);
}

function header(answers, additional = 0, flags = 0x8400, questions = 0) {
  const h = Buffer.alloc(12);
  h.writeUInt16BE(flags, 2); h.writeUInt16BE(questions, 4); h.writeUInt16BE(answers, 6); h.writeUInt16BE(additional, 10);
  return h;
}

function ipv4Bytes(ip) { return Buffer.from(ip.split('.').map(Number)); }
function ipv6Bytes(ip) {
  ip = ip.split('%')[0];
  if (!net.isIPv6(ip)) throw new Error('not IPv6: ' + ip);
  let [head, tail] = ip.split('::');
  const parse = s => (s ? s.split(':') : []);
  let hp = parse(head), tp = tail === undefined ? [] : parse(tail);
  const last = (tp.length ? tp : hp)[(tp.length ? tp : hp).length - 1];
  const words = [];
  const expand = parts => {
    const out = [];
    for (const p of parts) {
      if (p.includes('.')) { const b = ipv4Bytes(p); out.push((b[0] << 8) | b[1], (b[2] << 8) | b[3]); } else out.push(parseInt(p, 16));
    }
    return out;
  };
  const hw = expand(hp), tw = expand(tp);
  const fill = tail === undefined ? 0 : 8 - hw.length - tw.length;
  words.push(...hw, ...Array(fill).fill(0), ...tw);
  void last;
  const b = Buffer.alloc(16);
  words.forEach((w, i) => b.writeUInt16BE(w, i * 2));
  return b;
}
function ipv6Text(b) {
  const words = [];
  for (let i = 0; i < 16; i += 2) words.push(b.readUInt16BE(i).toString(16));
  return words.join(':').replace(/(^|:)0(:0)+(:|$)/, '::').replace(/:::+/, '::');
}

class Announcement {
  constructor(service, instance, host, addresses, port, txt, addresses6 = []) {
    this.service = service; this.instance = instance; this.host = host;
    this.addresses = addresses.slice(); this.addresses6 = addresses6.slice();
    this.port = port; this.txt = txt.slice();
  }
  get full() { return this.instance + '.' + this.service; }
  /** The response datagram. TTL 0 is the goodbye. */
  packet(ttl) {
    const full = this.full;
    const txt = [];
    for (const [k, v] of this.txt) {
      const entry = Buffer.from(k + '=' + v, 'utf8').subarray(0, 255);
      txt.push(Buffer.from([entry.length]), entry);
    }
    const port = Buffer.alloc(6); port.writeUInt16BE(this.port, 4);
    const records = [
      record(this.service, PTR, name(full), ttl),
      record(full, SRV, Buffer.concat([port, name(this.host)]), ttl, true),
      record(full, TXT, Buffer.concat(txt), ttl, true),
    ];
    for (const ip of this.addresses) records.push(record(this.host, A, ipv4Bytes(ip), ttl, true));
    for (const ip of this.addresses6) records.push(record(this.host, AAAA, ipv6Bytes(ip), ttl, true));
    return Buffer.concat([header(records.length), ...records]);
  }
}

function readName(p, i) {
  const labels = [];
  let end = null;
  for (let k = 0; k < 128; k++) {
    if (i >= p.length) throw new RangeError('name runs past the packet');
    const n = p[i];
    if (n === 0) { i++; break; }
    if ((n & 0xc0) === 0xc0) {
      if (end === null) end = i + 2;
      i = ((n & 0x3f) << 8) | p[i + 1];
      continue;
    }
    labels.push(p.toString('utf8', i + 1, i + 1 + n));
    i += 1 + n;
  }
  return [labels.join('.'), end !== null ? end : i];
}

/** [flags, questions [[name, type, class]], records [[section, owner, type, class, ttl, rdata, target]]]. */
function parse(p) {
  const flags = p.readUInt16BE(2), qd = p.readUInt16BE(4), an = p.readUInt16BE(6), ns = p.readUInt16BE(8), ar = p.readUInt16BE(10);
  let i = 12;
  const questions = [];
  for (let k = 0; k < qd; k++) {
    const [n, j] = readName(p, i); i = j;
    questions.push([n, p.readUInt16BE(i), p.readUInt16BE(i + 2)]);
    i += 4;
  }
  const records = [];
  for (const [section, count] of [['an', an], ['ns', ns], ['ar', ar]]) {
    for (let k = 0; k < count; k++) {
      const [n, j] = readName(p, i); i = j;
      const t = p.readUInt16BE(i), c = p.readUInt16BE(i + 2), ttl = p.readUInt32BE(i + 4), ln = p.readUInt16BE(i + 8);
      i += 10;
      if (i + ln > p.length) throw new RangeError('record runs past the packet');
      // target: the name a PTR points to, or the host an SRV names.
      records.push([section, n, t, c, ttl, p.subarray(i, i + ln),
        t === PTR ? readName(p, i)[0] : t === SRV && ln >= 7 ? readName(p, i + 6)[0] : null]);
      i += ln;
    }
  }
  return [flags, questions, records];
}

module.exports = { PORT, A, PTR, TXT, AAAA, SRV, name, record, header, Announcement, parse, ipv4Bytes, ipv6Bytes, ipv6Text };
