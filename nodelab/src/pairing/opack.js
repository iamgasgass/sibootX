'use strict';
// OPACK, Apple's compact binary encoding, for the dictionaries of pair-setup
// M5/M6. Values: true/false, integers (Number or BigInt), floats (Number that
// isn't whole, or {float: x}), strings, Buffers, arrays, plain objects.
// Decoding keeps a back-reference table as the a-Shell build's opack.py does.

function pushLen(out, n, inline, ladder) {
  if (n <= 0x20) out.push(Buffer.from([inline + n]));
  else if (n <= 0xff) out.push(Buffer.from([ladder[0], n]));
  else if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = ladder[1]; b.writeUInt16LE(n, 1); out.push(b); }
  else if (n <= 0xffffffff) { const b = Buffer.alloc(5); b[0] = ladder[2]; b.writeUInt32LE(n, 1); out.push(b); }
  else { const b = Buffer.alloc(9); b[0] = ladder[3]; b.writeBigUInt64LE(BigInt(n), 1); out.push(b); }
}

function enc(v, out) {
  if (v === true) out.push(Buffer.from([0x01]));
  else if (v === false) out.push(Buffer.from([0x02]));
  else if (typeof v === 'bigint' || (typeof v === 'number' && Number.isInteger(v))) {
    const n = BigInt(v);
    if (n <= 0x27n && n >= 0n) out.push(Buffer.from([Number(n) + 8]));
    else if (n <= 0xffn) out.push(Buffer.from([0x30, Number(n)]));
    else if (n <= 0xffffn) { const b = Buffer.alloc(3); b[0] = 0x31; b.writeUInt16LE(Number(n), 1); out.push(b); }
    else if (n <= 0xffffffffn) { const b = Buffer.alloc(5); b[0] = 0x32; b.writeUInt32LE(Number(n), 1); out.push(b); }
    else { const b = Buffer.alloc(9); b[0] = 0x33; b.writeBigUInt64LE(n, 1); out.push(b); }
  } else if (typeof v === 'number' || (v && typeof v === 'object' && typeof v.float === 'number' &&
             Object.keys(v).length === 1)) {
    const b = Buffer.alloc(9); b[0] = 0x36; b.writeDoubleLE(typeof v === 'number' ? v : v.float, 1); out.push(b);
  } else if (typeof v === 'string') {
    const raw = Buffer.from(v, 'utf8');
    pushLen(out, raw.length, 0x40, [0x61, 0x62, 0x63, 0x64]);
    out.push(raw);
  } else if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    pushLen(out, v.length, 0x70, [0x91, 0x92, 0x93, 0x94]);
    out.push(Buffer.from(v));
  } else if (Array.isArray(v)) {
    out.push(Buffer.from([v.length < 15 ? 0xd0 + v.length : 0xdf]));
    for (const item of v) enc(item, out);
    if (v.length >= 15) out.push(Buffer.from([0x03]));
  } else if (v && typeof v === 'object') {
    const keys = Object.keys(v);
    out.push(Buffer.from([keys.length < 15 ? 0xe0 + keys.length : 0xef]));
    for (const k of keys) { enc(k, out); enc(v[k], out); }
    if (keys.length >= 15) out.push(Buffer.from([0x03]));
  } else out.push(Buffer.from([0x04]));
}

function encode(value) { const out = []; enc(value, out); return Buffer.concat(out); }

class Reader {
  constructor(data) { this.data = data; this.pos = 0; this.objects = []; }
  take(n) {
    const end = this.pos + n;
    if (end > this.data.length) throw new Error('truncated OPACK');
    const chunk = this.data.subarray(this.pos, end);
    this.pos = end;
    return chunk;
  }
  uint(size) {
    const b = this.take(size);
    if (size === 1) return b[0];
    if (size === 2) return b.readUInt16LE(0);
    if (size === 4) return b.readUInt32LE(0);
    const n = b.readBigUInt64LE(0);
    return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
  }
  remember(kind, value) {
    const same = this.objects.some(([k, v]) => k === kind &&
      (Buffer.isBuffer(v) ? Buffer.isBuffer(value) && v.equals(value) : v === value));
    if (!same) this.objects.push([kind, value]);
    return value;
  }
  sizedLen(tag, inline) {
    const u8 = inline + 0x21;
    if (tag < u8) return tag - inline;
    const size = { 0: 1, 1: 2, 2: 4, 3: 8 }[tag - u8];
    if (size === undefined) throw new Error('bad OPACK length tag 0x' + tag.toString(16));
    return Number(this.uint(size));
  }
  lookup(index) {
    if (index >= this.objects.length) {
      throw new Error('OPACK back-reference ' + index + ' out of range (' + this.objects.length + ' seen)');
    }
    return this.objects[index][1];
  }
  peek() {
    if (this.pos >= this.data.length) throw new Error('unterminated OPACK collection');
    return this.data[this.pos];
  }
  value() {
    const tag = this.take(1)[0];
    if (tag === 0x01) return true;
    if (tag === 0x02) return false;
    if (tag >= 0x08 && tag <= 0x2f) return tag - 8;
    if (tag >= 0x30 && tag <= 0x33) return this.remember('int', this.uint(1 << (tag - 0x30)));
    if (tag === 0x35) return this.remember('real', this.take(4).readFloatLE(0));
    if (tag === 0x36) return this.remember('real', this.take(8).readDoubleLE(0));
    if (tag >= 0x40 && tag <= 0x64) return this.remember('str', this.take(this.sizedLen(tag, 0x40)).toString('utf8'));
    if (tag >= 0x70 && tag <= 0x94) return this.remember('data', Buffer.from(this.take(this.sizedLen(tag, 0x70))));
    if (tag >= 0xa0 && tag <= 0xc0) return this.lookup(tag - 0xa0);
    if (tag >= 0xc1 && tag <= 0xc4) return this.lookup(Number(this.uint(1 << (tag - 0xc1))));
    if (tag >= 0xd0 && tag <= 0xdf) {
      const items = [];
      if (tag === 0xdf) { while (this.peek() !== 0x03) items.push(this.value()); this.pos++; } else {
        for (let i = 0; i < tag - 0xd0; i++) items.push(this.value());
      }
      return items;
    }
    if (tag >= 0xe0 && tag <= 0xef) {
      const out = {};
      const entry = () => {
        const key = this.value();
        out[typeof key === 'string' ? key : String(key)] = this.value();
      };
      if (tag === 0xef) { while (this.peek() !== 0x03) entry(); this.pos++; } else {
        for (let i = 0; i < tag - 0xe0; i++) entry();
      }
      return out;
    }
    throw new Error('unsupported OPACK tag 0x' + tag.toString(16));
  }
}

function decode(data) {
  const r = new Reader(Buffer.from(data));
  const v = r.value();
  if (r.pos !== r.data.length) throw new Error('trailing bytes after OPACK value');
  return v;
}

module.exports = { encode, decode };
