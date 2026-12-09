'use strict';
// Just enough DER for CSRs, certificates, PKCS#12 and CMS: an encoder and a
// reader that walks TLVs.

function bigToBytes(n) {
  let hex = n.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from(hex, 'hex');
}

function length(n) {
  if (n < 0x80) return Buffer.from([n]);
  const raw = bigToBytes(BigInt(n));
  return Buffer.concat([Buffer.from([0x80 | raw.length]), raw]);
}

function tlv(tag, content) {
  content = Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), length(content.length), content]);
}
function seq(...parts) { return tlv(0x30, Buffer.concat(parts)); }
function setOf(...parts) { return tlv(0x31, Buffer.concat(parts)); }

function intBytes(bigEndian) {
  let v = Buffer.from(bigEndian);
  let i = 0;
  while (i < v.length && v[i] === 0) i++;
  v = v.subarray(i);
  if (!v.length || v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return tlv(0x02, v);
}
function integer(n) {
  n = BigInt(n);
  return intBytes(n === 0n ? Buffer.from([0]) : bigToBytes(n));
}

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const body = [parts[0] * 40 + parts[1]];
  for (let p of parts.slice(2)) {
    const chunk = [p & 0x7f];
    p = Math.floor(p / 128);
    while (p) { chunk.push(0x80 | (p & 0x7f)); p = Math.floor(p / 128); }
    body.push(...chunk.reverse());
  }
  return tlv(0x06, Buffer.from(body));
}

function null_() { return Buffer.from([5, 0]); }
function utf8(s) { return tlv(0x0c, Buffer.from(s, 'utf8')); }
function printable(s) { return tlv(0x13, Buffer.from(s, 'utf8')); }
function octets(b) { return tlv(0x04, b); }
function bits(b) { return tlv(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(b)])); }
/** [n] EXPLICIT / constructed context tag. */
function ctx(n, content) { return tlv(0xa0 | n, content); }

function pad2(n) { return String(n).padStart(2, '0'); }
function utcTime(unix) {
  const d = new Date(unix * 1000);
  const s = pad2(d.getUTCFullYear() % 100) + pad2(d.getUTCMonth() + 1) + pad2(d.getUTCDate()) +
    pad2(d.getUTCHours()) + pad2(d.getUTCMinutes()) + pad2(d.getUTCSeconds()) + 'Z';
  return tlv(0x17, Buffer.from(s));
}

class Tlv {
  constructor(tag, raw, content) { this.tag = tag; this.raw = raw; this.content = content; }
}

/** [Tlv, rest]. Throws on bad DER. */
function read(data) {
  if (data.length < 2) throw new Error('truncated DER');
  const tag = data[0];
  let n, header;
  if ((data[1] & 0x80) === 0) { n = data[1]; header = 2; } else {
    const k = data[1] & 0x7f;
    if (k === 0 || k > 4 || data.length < 2 + k) throw new Error('bad DER length');
    n = 0;
    for (let i = 0; i < k; i++) n = n * 256 + data[2 + i];
    header = 2 + k;
  }
  const end = header + n;
  if (end > data.length) throw new Error('truncated DER');
  return [new Tlv(tag, data.subarray(0, end), data.subarray(header, end)), data.subarray(end)];
}

function children(content) {
  const out = [];
  let rest = content;
  while (rest.length) {
    const [t, r] = read(rest);
    out.push(t);
    rest = r;
  }
  return out;
}

/** UTCTime or GeneralizedTime as unix seconds, or null. */
function time(t) {
  let text = t.content.toString('latin1');
  if (!text.endsWith('Z')) return null;
  text = text.slice(0, -1);
  let year, rest;
  if (t.tag === 0x17) {
    const y = parseInt(text.slice(0, 2), 10);
    year = y < 50 ? 2000 + y : 1900 + y; rest = text.slice(2);
  } else if (t.tag === 0x18) {
    year = parseInt(text.slice(0, 4), 10); rest = text.slice(4);
  } else return null;
  const f = [0, 2, 4, 6, 8].map(i => rest.slice(i, i + 2));
  if (f.some(x => !/^\d\d$/.test(x)) || isNaN(year)) return null;
  const [mo, d, h, mi, s] = f.map(Number);
  return Date.UTC(year, mo - 1, d, h, mi, s) / 1000;
}

/** The parts of an X.509 certificate signing needs. */
function certInfo(der) {
  const [cert] = read(der);
  const parts = children(cert.content);
  if (parts.length < 3) throw new Error('not a certificate');
  const tbs = children(parts[0].content);
  const off = tbs.length && tbs[0].tag === 0xa0 ? 1 : 0;
  if (tbs.length < off + 6) throw new Error('short certificate');
  const validity = children(tbs[off + 3].content);
  const at = i => (validity.length > i ? time(validity[i]) || 0 : 0);
  return { serial: tbs[off].raw, issuer: tbs[off + 2].raw, subject: tbs[off + 4].raw, spki: tbs[off + 5].raw,
    notBefore: at(0), notAfter: at(1) };
}

/** The first value of `dotted` inside a Name (2.5.4.3 = CN), as text. */
function nameValue(name, dotted) {
  const want = oid(dotted);
  try {
    const [n] = read(name);
    for (const rdn of children(n.content)) {
      for (const atv of children(rdn.content)) {
        const kv = children(atv.content);
        if (kv.length === 2 && kv[0].raw.equals(want)) return kv[1].content.toString('utf8');
      }
    }
  } catch (e) { /* not a Name */ }
  return null;
}

module.exports = { length, tlv, seq, setOf, intBytes, integer, oid, null: null_, utf8, printable, octets, bits,
  ctx, utcTime, Tlv, read, children, time, certInfo, nameValue, bigToBytes };
