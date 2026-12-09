'use strict';
// Property lists, XML and binary, written byte for byte as Python's plistlib
// writes them (sorted keys, tab indentation, base64 lines) and read as it
// reads them. Values: plain objects (dicts), arrays, strings, booleans,
// integers (Number or BigInt), Real (a <real> that is whole, kept as one;
// other reals are Numbers), Date, Buffer (data) and UID (binary only).

class Real { constructor(v) { this.value = Number(v); } valueOf() { return this.value; } }
class UID { constructor(v) { this.data = Number(v); } }
class PlistError extends Error {}

const HEADER = '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' +
  '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n';

const isInt = v => typeof v === 'bigint' || (typeof v === 'number' && Number.isInteger(v) && !Object.is(v, -0));
const isDict = v => v && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v) && !(v instanceof Date) &&
  !(v instanceof Real) && !(v instanceof UID) && !(v instanceof Uint8Array);
const sortedKeys = (o, sort) => (sort ? Object.keys(o).sort() : Object.keys(o));

function escape(text) {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) throw new PlistError('strings can\'t contain control characters; use bytes instead');
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function pyFloat(v) {
  if (Number.isNaN(v)) return 'nan';
  if (v === Infinity) return 'inf';
  if (v === -Infinity) return '-inf';
  if (Number.isInteger(v) && Math.abs(v) < 1e16) return v.toFixed(1);
  let s = String(v);
  if (/e/.test(s)) {
    // Python: 1e+16 -> 1e+16, 1e-05 -> 1e-05
    s = s.replace(/e([+-])(\d)$/, 'e$10$2');
  }
  return s;
}

function dateText(d) { return d.toISOString().replace(/\.\d{3}Z$/, 'Z'); }

/** XML, as plistlib.dumps(value, fmt=FMT_XML, sort_keys=sort) writes it. */
function dumpsXml(value, sort = true) {
  const out = [HEADER, '<plist version="1.0">\n'];
  let level = 0;
  const ind = () => '\t'.repeat(level);
  const writeln = line => { if (line) out.push(ind() + line); out.push('\n'); };
  const simple = (el, text) => writeln(text === undefined ? '<' + el + '/>' : '<' + el + '>' + escape(text) + '</' + el + '>');
  const write = v => {
    if (typeof v === 'string') simple('string', v);
    else if (v === true) writeln('<true/>');
    else if (v === false) writeln('<false/>');
    else if (isInt(v)) {
      if (v < -(2n ** 63n) || v >= 2n ** 64n) throw new PlistError('int out of range');
      simple('integer', String(v));
    } else if (typeof v === 'number' || v instanceof Real) simple('real', pyFloat(Number(v)));
    else if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
      writeln('<data>');
      const max = Math.max(16, 76 - 8 * level);
      const bin = Math.floor(max / 4) * 3, b = Buffer.from(v);
      for (let i = 0; i < b.length; i += bin) writeln(b.subarray(i, i + bin).toString('base64'));
      writeln('</data>');
    } else if (v instanceof Date) simple('date', dateText(v));
    else if (Array.isArray(v)) {
      if (!v.length) { writeln('<array/>'); return; }
      writeln('<array>'); level++;
      for (const x of v) write(x);
      level--; writeln('</array>');
    } else if (isDict(v)) {
      const keys = sortedKeys(v, sort).filter(k => v[k] !== undefined);
      if (!keys.length) { writeln('<dict/>'); return; }
      writeln('<dict>'); level++;
      for (const k of keys) { simple('key', k); write(v[k]); }
      level--; writeln('</dict>');
    } else throw new PlistError('unsupported type: ' + typeof v);
  };
  write(value);
  out.push('</plist>\n');
  return Buffer.from(out.join(''), 'utf8');
}

const FMT = { 1: 1, 2: 2, 4: 4, 8: 8 };
const countToSize = n => (n < 1 << 8 ? 1 : n < 1 << 16 ? 2 : n < 2 ** 32 ? 4 : 8);
function uintBE(n, size) {
  const b = Buffer.alloc(size);
  if (size === 8) b.writeBigUInt64BE(BigInt(n), 0); else b.writeUIntBE(Number(n), 0, size);
  return b;
}

/** Binary, as plistlib.dumps(value, fmt=FMT_BINARY, sort_keys=sort) writes it. */
function dumpsBinary(value, sort = true) {
  const objlist = [], table = new Map(), ids = new Map();
  const scalarKey = v => {
    if (typeof v === 'string') return 's:' + v;
    if (v === true || v === false) return 'b:' + v;
    if (isInt(v)) return 'i:' + String(v);
    if (typeof v === 'number' || v instanceof Real) return 'f:' + Number(v);
    if (v instanceof Date) return 'd:' + v.getTime();
    if (Buffer.isBuffer(v) || v instanceof Uint8Array) return 'x:' + Buffer.from(v).toString('hex');
    return null;
  };
  const refOf = v => { const k = scalarKey(v); return k !== null ? table.get(k) : ids.get(v); };
  const flatten = v => {
    const k = scalarKey(v);
    if (k !== null) { if (table.has(k)) return; } else if (ids.has(v)) return;
    const n = objlist.length;
    objlist.push(v);
    if (k !== null) table.set(k, n); else ids.set(v, n);
    if (isDict(v)) {
      const keys = sortedKeys(v, sort).filter(key => v[key] !== undefined);
      for (const key of keys) flatten(key);
      for (const key of keys) flatten(v[key]);
    } else if (Array.isArray(v)) for (const x of v) flatten(x);
  };
  flatten(value);
  const refSize = countToSize(objlist.length);
  const parts = [Buffer.from('bplist00')];
  let pos = 8;
  const offsets = [];
  const push = b => { parts.push(b); pos += b.length; };
  const size = (token, n) => {
    if (n < 15) push(Buffer.from([token | n]));
    else if (n < 1 << 8) push(Buffer.from([token | 0xf, 0x10, n]));
    else if (n < 1 << 16) push(Buffer.concat([Buffer.from([token | 0xf, 0x11]), uintBE(n, 2)]));
    else if (n < 2 ** 32) push(Buffer.concat([Buffer.from([token | 0xf, 0x12]), uintBE(n, 4)]));
    else push(Buffer.concat([Buffer.from([token | 0xf, 0x13]), uintBE(n, 8)]));
  };
  const refs = list => Buffer.concat(list.map(r => uintBE(r, refSize)));
  for (const v of objlist) {
    offsets.push(pos);
    if (v === null || v === undefined) push(Buffer.from([0]));
    else if (v === false) push(Buffer.from([8]));
    else if (v === true) push(Buffer.from([9]));
    else if (isInt(v)) {
      const n = BigInt(v);
      if (n < 0n) { const b = Buffer.alloc(9); b[0] = 0x13; b.writeBigInt64BE(n, 1); push(b); }
      else if (n < 1n << 8n) push(Buffer.from([0x10, Number(n)]));
      else if (n < 1n << 16n) push(Buffer.concat([Buffer.from([0x11]), uintBE(n, 2)]));
      else if (n < 1n << 32n) push(Buffer.concat([Buffer.from([0x12]), uintBE(n, 4)]));
      else if (n < 1n << 63n) push(Buffer.concat([Buffer.from([0x13]), uintBE(n, 8)]));
      else if (n < 1n << 64n) {
        const b = Buffer.alloc(17); b[0] = 0x14; b.writeBigUInt64BE(n, 9); push(b);
      } else throw new PlistError('int out of range');
    } else if (typeof v === 'number' || v instanceof Real) {
      const b = Buffer.alloc(9); b[0] = 0x23; b.writeDoubleBE(Number(v), 1); push(b);
    } else if (v instanceof Date) {
      const b = Buffer.alloc(9); b[0] = 0x33; b.writeDoubleBE((v.getTime() - Date.UTC(2001, 0, 1)) / 1000, 1); push(b);
    } else if (Buffer.isBuffer(v) || v instanceof Uint8Array) { size(0x40, v.length); push(Buffer.from(v)); }
    else if (typeof v === 'string') {
      // eslint-disable-next-line no-control-regex
      if (/^[\x00-\x7f]*$/.test(v)) { size(0x50, v.length); push(Buffer.from(v, 'latin1')); } else {
        const le = Buffer.from(v, 'utf16le');
        const be = Buffer.alloc(le.length);
        for (let i = 0; i < le.length; i += 2) { be[i] = le[i + 1]; be[i + 1] = le[i]; }
        size(0x60, be.length / 2); push(be);
      }
    } else if (v instanceof UID) {
      const n = v.data;
      if (n < 0) throw new PlistError('UIDs must be positive');
      if (n < 1 << 8) push(Buffer.from([0x80, n]));
      else if (n < 1 << 16) push(Buffer.concat([Buffer.from([0x81]), uintBE(n, 2)]));
      else if (n < 2 ** 32) push(Buffer.concat([Buffer.from([0x83]), uintBE(n, 4)]));
      else push(Buffer.concat([Buffer.from([0x87]), uintBE(n, 8)]));
    } else if (Array.isArray(v)) { size(0xa0, v.length); push(refs(v.map(refOf))); }
    else if (isDict(v)) {
      const keys = sortedKeys(v, sort).filter(key => v[key] !== undefined);
      size(0xd0, keys.length);
      push(refs(keys.map(refOf)));
      push(refs(keys.map(key => refOf(v[key]))));
    } else throw new PlistError('unsupported type');
  }
  const tableOffset = pos;
  const offsetSize = countToSize(tableOffset);
  push(Buffer.concat(offsets.map(o => uintBE(o, offsetSize))));
  const trailer = Buffer.alloc(32);
  trailer[6] = offsetSize; trailer[7] = refSize;
  trailer.writeBigUInt64BE(BigInt(objlist.length), 8);
  trailer.writeBigUInt64BE(0n, 16);
  trailer.writeBigUInt64BE(BigInt(tableOffset), 24);
  push(trailer);
  void FMT;
  return Buffer.concat(parts);
}

function dumps(value, { binary = false, sort = true } = {}) {
  return binary ? dumpsBinary(value, sort) : dumpsXml(value, sort);
}

// ------------------------------------------------------------------ reading

function readUInt(b, at, size) {
  if (size === 8) { const n = b.readBigUInt64BE(at); return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n; }
  return b.readUIntBE(at, size);
}

function loadsBinary(b) {
  if (b.length < 40) throw new PlistError('invalid file');
  const t = b.length - 32;
  const offsetSize = b[t + 6], refSize = b[t + 7];
  const numObjects = Number(b.readBigUInt64BE(t + 8)), top = Number(b.readBigUInt64BE(t + 16));
  const tableOffset = Number(b.readBigUInt64BE(t + 24));
  if (![1, 2, 4, 8].includes(offsetSize) || ![1, 2, 4, 8].includes(refSize) || tableOffset + numObjects * offsetSize > t) {
    throw new PlistError('invalid file');
  }
  const offsets = [];
  for (let i = 0; i < numObjects; i++) offsets.push(Number(readUInt(b, tableOffset + i * offsetSize, offsetSize)));
  const cache = new Map();
  const active = new Set();
  const lengthAt = (info, at) => {
    if (info !== 0xf) return [info, at];
    const m = b[at], s = 1 << (m & 3);
    return [Number(readUInt(b, at + 1, s)), at + 1 + s];
  };
  const read = ref => {
    if (cache.has(ref)) return cache.get(ref);
    if (ref >= numObjects || active.has(ref)) throw new PlistError('invalid file');
    active.add(ref);
    let at = offsets[ref];
    const token = b[at], kind = token & 0xf0, info = token & 0x0f;
    let v;
    if (token === 0x00) v = null;
    else if (token === 0x08) v = false;
    else if (token === 0x09) v = true;
    else if (token === 0x0f) v = Buffer.alloc(0);
    else if (kind === 0x10) {
      const s = 1 << info;
      if (s === 16) { v = b.readBigInt64BE(at + 9); if (Number.isSafeInteger(Number(v))) v = Number(v); }
      else if (s === 8) { v = b.readBigInt64BE(at + 1); if (Number.isSafeInteger(Number(v))) v = Number(v); }
      else v = b.readUIntBE(at + 1, s);
    } else if (token === 0x22) v = b.readFloatBE(at + 1);
    else if (token === 0x23) v = b.readDoubleBE(at + 1);
    else if (token === 0x33) v = new Date(Date.UTC(2001, 0, 1) + b.readDoubleBE(at + 1) * 1000);
    else if (kind === 0x40) { const [n, s] = lengthAt(info, at + 1); v = Buffer.from(b.subarray(s, s + n)); }
    else if (kind === 0x50) { const [n, s] = lengthAt(info, at + 1); v = b.toString('latin1', s, s + n); }
    else if (kind === 0x60) {
      const [n, s] = lengthAt(info, at + 1);
      const be = b.subarray(s, s + n * 2), le = Buffer.alloc(be.length);
      for (let i = 0; i < be.length; i += 2) { le[i] = be[i + 1]; le[i + 1] = be[i]; }
      v = le.toString('utf16le');
    } else if (kind === 0x80) v = new UID(readUInt(b, at + 1, info + 1));
    else if (kind === 0xa0) {
      const [n, s] = lengthAt(info, at + 1);
      v = [];
      for (let i = 0; i < n; i++) v.push(read(Number(readUInt(b, s + i * refSize, refSize))));
    } else if (kind === 0xd0) {
      const [n, s] = lengthAt(info, at + 1);
      v = {};
      for (let i = 0; i < n; i++) {
        const key = read(Number(readUInt(b, s + i * refSize, refSize)));
        v[String(key)] = read(Number(readUInt(b, s + (n + i) * refSize, refSize)));
      }
    } else throw new PlistError('unknown binary plist token 0x' + token.toString(16));
    if (typeof v === 'number' && (token === 0x22 || token === 0x23) && Number.isInteger(v)) v = new Real(v);
    active.delete(ref);
    cache.set(ref, v);
    return v;
  };
  return read(top);
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
function unescapeXml(s) {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|\w+);/g, (m, e) => {
    if (e[0] === '#') return String.fromCodePoint(e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
    return ENTITIES[e] !== undefined ? ENTITIES[e] : m;
  });
}

function loadsXml(text) {
  // Tokens: tags and text, comments and processing instructions dropped.
  const tokens = [];
  const re = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<!\[CDATA\[([\s\S]*?)\]\]>|<(\/?)([A-Za-z_][\w:.-]*)([^>]*?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(text))) {
    if (m[1] !== undefined) tokens.push({ text: m[1] });
    else if (m[3]) tokens.push({ tag: m[3], close: !!m[2], empty: !!m[5] });
    else if (m[6] !== undefined) tokens.push({ text: unescapeXml(m[6]) });
  }
  let i = 0;
  const skipWs = () => { while (i < tokens.length && tokens[i].text !== undefined && !tokens[i].text.trim()) i++; };
  const textUntil = tag => {
    let s = '';
    while (i < tokens.length && tokens[i].text !== undefined) s += tokens[i++].text;
    const t = tokens[i++];
    if (!t || t.tag !== tag || !t.close) throw new PlistError('unexpected element in ' + tag);
    return s;
  };
  const value = () => {
    skipWs();
    const t = tokens[i++];
    if (!t || !t.tag || t.close) throw new PlistError('invalid XML plist');
    const tag = t.tag;
    if (t.empty) {
      if (tag === 'true') return true;
      if (tag === 'false') return false;
      if (tag === 'dict') return {};
      if (tag === 'array') return [];
      if (tag === 'string') return '';
      if (tag === 'data') return Buffer.alloc(0);
      throw new PlistError('empty <' + tag + '/>');
    }
    if (tag === 'true' || tag === 'false') { textUntil(tag); return tag === 'true'; }
    if (tag === 'string' || tag === 'key') return textUntil(tag);
    if (tag === 'integer') {
      const raw = textUntil(tag).trim();
      const n = /^[+-]?0[xX]/.test(raw) ? BigInt(raw.replace(/^\+/, '')) : BigInt(raw);
      return Number.isSafeInteger(Number(n)) ? Number(n) : n;
    }
    if (tag === 'real') {
      const raw = textUntil(tag).trim();
      const v = /^[+-]?inf/i.test(raw) ? (raw[0] === '-' ? -Infinity : Infinity) : /^nan$/i.test(raw) ? NaN : parseFloat(raw);
      return Number.isInteger(v) ? new Real(v) : v;
    }
    if (tag === 'data') return Buffer.from(textUntil(tag).replace(/\s+/g, ''), 'base64');
    if (tag === 'date') return new Date(textUntil(tag).trim());
    if (tag === 'array') {
      const out = [];
      for (;;) {
        skipWs();
        if (tokens[i] && tokens[i].tag === 'array' && tokens[i].close) { i++; return out; }
        out.push(value());
      }
    }
    if (tag === 'dict') {
      const out = {};
      for (;;) {
        skipWs();
        const k = tokens[i];
        if (k && k.tag === 'dict' && k.close) { i++; return out; }
        if (!k || k.tag !== 'key') throw new PlistError('missing key in dict');
        const key = k.empty ? (i++, '') : (i++, textUntil('key'));
        out[key] = value();
      }
    }
    if (tag === 'plist') {
      const v = value();
      skipWs();
      return v;
    }
    throw new PlistError('unknown element <' + tag + '>');
  };
  skipWs();
  if (!tokens.length) throw new PlistError('invalid XML plist');
  return value();
}

/** A plist's value, XML or binary. Throws PlistError. */
function loads(data) {
  const b = Buffer.isBuffer(data) ? data : Buffer.from(data);
  try {
    if (b.subarray(0, 8).toString('latin1') === 'bplist00') return loadsBinary(b);
    let text = b.toString('utf8');
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return loadsXml(text);
  } catch (e) {
    if (e instanceof PlistError) throw e;
    throw new PlistError('invalid plist: ' + e.message);
  }
}

module.exports = { Real, UID, PlistError, dumps, dumpsXml, dumpsBinary, loads, isDict };
